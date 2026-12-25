package core

// PC-side companion for the Moonlight fork. It is intentionally a small,
// clean-room UDP relay that uses only this project's Go code. It does not
// depend on any external program code.
//
// Real-time UDP is forwarded one datagram at a time. Only Moonlight's
// low-volume HTTP/HTTPS/RTSP TCP traffic travels through KCP+smux.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"
)

type helperUDPPeer struct {
	conn *net.UDPConn
	port int
}

type relayHelper struct {
	conn *net.UDPConn
	conv uint32
	stop chan struct{}
	mu   sync.Mutex
	peer *net.UDPAddr
	kc   *kcpConn

	udpMu      sync.Mutex
	udpPeers   map[int]*helperUDPPeer
	framesIn   atomic.Int64
	framesOut  atomic.Int64
	udpIn      atomic.Int64
	udpOut     atomic.Int64
	kcpPackets atomic.Int64
	started    bool
}

// RunMoonlightHelper serves the NatPierce virtual interface. The default
// listen address is 10.6.22.1:45890, the same virtual PC address used by the
// already verified mobile tunnel. It never opens a public WAN listener.
func RunMoonlightHelper(listenAddr string) error {
	if listenAddr == "" {
		listenAddr = "10.6.22.1:45890"
	}
	ua, err := net.ResolveUDPAddr("udp4", listenAddr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp4", ua)
	if err != nil {
		return fmt.Errorf("listen %s (is NatPierce PC network active?): %w", listenAddr, err)
	}
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)
	local := conn.LocalAddr().(*net.UDPAddr)
	h := &relayHelper{conn: conn, udpPeers: make(map[int]*helperUDPPeer)}
	log.Printf("NatPierce Moonlight helper listening on %s", local.String())
	log.Printf("TCP targets on loopback: %v; realtime UDP targets: %v", relayTCPPorts, relayUDPPorts)
	go h.statsLoop()
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		if n < 5 || string(buf[:4]) != relayMagic {
			continue
		}
		if addr.Port != relaySourcePort {
			continue
		}
		h.framesIn.Add(1)
		body := append([]byte(nil), buf[5:n]...) // detach from reused read buffer
		switch buf[4] {
		case relayFrameKCP:
			if len(body) < 24 {
				continue
			}
			conv := binary.LittleEndian.Uint32(body)
			h.kcpPackets.Add(1)
			h.mu.Lock()
			if !h.started || h.conv != conv {
				// Only a new KCP PUSH at sequence zero can start a session.
				if body[4] != 81 || binary.LittleEndian.Uint32(body[12:]) != 0 {
					h.mu.Unlock()
					continue
				}
				old := h.kc
				if h.stop != nil {
					close(h.stop)
				}
				h.started = true
				h.peer = addr
				h.conv = conv
				h.startLocked()
				if old != nil {
					go old.Close()
				}
			}
			kc, peer := h.kc, h.peer
			h.mu.Unlock()
			if sameAddr(peer, addr) {
				kc.input(body)
			}
		case relayFrameUDPToPC:
			if len(body) < 2 {
				continue
			}
			h.mu.Lock()
			valid := sameAddr(h.peer, addr)
			h.mu.Unlock()
			if !valid {
				continue
			}
			port := int(binary.BigEndian.Uint16(body[:2]))
			if err := h.forwardUDPToSunshine(port, addr, body[2:]); err != nil {
				continue
			}
		}
	}
}

// Windows supplies the IP and UDP headers on the virtual adapter.
func (h *relayHelper) sendFrame(peer *net.UDPAddr, typ byte, body []byte) {
	if peer == nil {
		return
	}
	if _, err := h.conn.WriteToUDP(relayFrame(typ, body), peer); err == nil {
		h.framesOut.Add(1)
	}
}

func (h *relayHelper) startLocked() {
	peer := h.peer
	kc := newKCPConn(h.conv, func(pkt []byte) {
		h.kcpPackets.Add(1)
		h.sendFrame(peer, relayFrameKCP, pkt)
	})
	h.kc = kc
	h.stop = make(chan struct{})
	kc.startTicker(h.stop)
	go func() {
		defer kc.Close()
		defer func() {
			h.mu.Lock()
			if h.kc == kc {
				close(h.stop)
				h.stop = nil
				h.started = false
				h.peer = nil
			}
			h.mu.Unlock()
		}()
		sess, err := smux.Server(kc, relayMuxConfig())
		if err != nil {
			log.Printf("helper smux server: %v", err)
			return
		}
		defer sess.Close()
		log.Printf("helper: reliable stream from %s", peer)
		for {
			stream, err := sess.AcceptStream()
			if err != nil {
				if !errors.Is(err, io.EOF) {
					log.Printf("helper smux accept ended: %v", err)
				}
				return
			}
			go h.handleTCPStream(stream)
		}
	}()
}

func isRelayTCPPort(port int) bool {
	for _, p := range relayTCPPorts {
		if p == port {
			return true
		}
	}
	return false
}

func isRelayUDPPort(port int) bool {
	for _, p := range relayUDPPorts {
		if p == port {
			return true
		}
	}
	return false
}

func (h *relayHelper) handleTCPStream(stream *smux.Stream) {
	defer stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(8 * time.Second))
	var pb [2]byte
	if _, err := io.ReadFull(stream, pb[:]); err != nil {
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	port := int(binary.BigEndian.Uint16(pb[:]))
	if !isRelayTCPPort(port) {
		log.Printf("helper rejected non-Moonlight TCP port %d", port)
		return
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp4", addr, 4*time.Second)
	if err != nil {
		log.Printf("helper TCP %s unavailable: %v", addr, err)
		return
	}
	defer conn.Close()
	log.Printf("helper TCP stream -> %s", addr)
	bridgeTCP(stream, conn.(*net.TCPConn))
}

func (h *relayHelper) forwardUDPToSunshine(port int, appAddr *net.UDPAddr, payload []byte) error {
	if !isRelayUDPPort(port) {
		return fmt.Errorf("not a Moonlight realtime port: %d", port)
	}
	h.udpMu.Lock()
	peer := h.udpPeers[port]
	if peer == nil {
		target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
		// DialUDP creates a connected socket; replies can only come from the
		// intended local Sunshine port.
		conn, err := net.DialUDP("udp4", nil, target)
		if err != nil {
			h.udpMu.Unlock()
			return err
		}
		_ = conn.SetReadBuffer(4 << 20)
		_ = conn.SetWriteBuffer(4 << 20)
		peer = &helperUDPPeer{conn: conn, port: port}
		h.udpPeers[port] = peer
		go h.readSunshineUDP(peer)
		log.Printf("helper realtime UDP -> 127.0.0.1:%d", port)
	}
	h.udpMu.Unlock()
	n, err := peer.conn.Write(payload)
	if err == nil {
		_ = n
		h.udpIn.Add(1)
	}
	return err
}

func (h *relayHelper) readSunshineUDP(peer *helperUDPPeer) {
	defer func() { h.udpMu.Lock(); delete(h.udpPeers, peer.port); h.udpMu.Unlock(); peer.conn.Close() }()
	buf := make([]byte, 65535)
	for {
		n, err := peer.conn.Read(buf)
		if err != nil {
			return
		}
		h.udpOut.Add(1)
		// One reply datagram -> one relay frame -> one UDP datagram delivered
		// to Moonlight's original loopback source port.
		h.mu.Lock()
		dest := h.peer
		h.mu.Unlock()
		h.sendFrame(dest, relayFrameUDPToPhone, udpToPCBody(peer.port, buf[:n]))
	}
}

func (h *relayHelper) statsLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		log.Printf("helper stats: relay-frames-in=%d out=%d kcp-packets=%d realtime-udp-in=%d out=%d",
			h.framesIn.Load(), h.framesOut.Load(), h.kcpPackets.Load(), h.udpIn.Load(), h.udpOut.Load())
	}
}
