package core

// In-app transport relay used by the Moonlight fork.
//
// The iPhone side is deliberately a userspace proxy: Moonlight talks ordinary
// BSD sockets to 127.0.0.1 and this file carries those streams over the already
// established NatPierce P2P tunnel. No NetworkExtension entitlement is needed.
// Real-time Moonlight UDP datagrams are forwarded one-for-one and never enter
// the reliable KCP stream. Only the low-volume HTTP/HTTPS/RTSP TCP connections
// use KCP (ARQ) + smux (parallel streams).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

const (
	relayHelperPort = 45890
	relaySourcePort = 45891

	relayMagic = "NPM1"
	relayMTU   = 1200

	relayFrameKCP        byte = 1
	relayFrameUDPToPC    byte = 2
	relayFrameUDPToPhone byte = 3
)

var relayTCPPorts = []int{47989, 47984, 48010}
var relayUDPPorts = []int{47998, 47999, 48000}

type relayState struct {
	c    *Client
	stop chan struct{}
	done chan struct{}

	kc   *kcpConn
	mux  *smux.Session
	mu   sync.Mutex
	udpM map[int]*relayUDPListener
	tcpL []net.Listener
	open bool
	errs atomic.Int64
	sent atomic.Int64
	recv atomic.Int64
	last atomic.Value
}

type relayUDPListener struct {
	port   int
	conn   *net.UDPConn
	mu     sync.Mutex
	client *net.UDPAddr
}

func (l *relayUDPListener) setClient(a *net.UDPAddr) {
	l.mu.Lock()
	l.client = a
	l.mu.Unlock()
}

func (l *relayUDPListener) getClient() *net.UDPAddr {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.client == nil {
		return nil
	}
	a := *l.client
	return &a
}

func relayKV(key string, dst []byte) []byte {
	return []byte(fmt.Sprintf("%s=127.0.0.1:%d", key, relayHelperPort))
}

// buildRelayIPv4UDP constructs the complete raw IPv4 packet consumed by the
// PC peer peer's TUN. The payload starts with the tiny relay frame header.
func buildRelayIPv4UDP(src, dst net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	// ID=0, flags/fragment=0 (single unfragmented datagram)
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	// IPv4 UDP checksum is optional and zero means "not computed".
	copy(pkt[28:], payload)
	return pkt
}

func parseRelayIPv4UDP(pkt []byte) (src net.IP, srcPort, dstPort int, payload []byte, ok bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return nil, 0, 0, nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 || pkt[9] != 17 {
		return nil, 0, 0, nil, false
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total > len(pkt) || total < ihl+8 {
		return nil, 0, 0, nil, false
	}
	ulen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if ulen < 8 || ihl+ulen > total {
		return nil, 0, 0, nil, false
	}
	src = append(net.IP(nil), pkt[12:16]...)
	return src, int(binary.BigEndian.Uint16(pkt[ihl : ihl+2])), int(binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])), pkt[ihl+8 : ihl+ulen], true
}

func relayFrame(typ byte, body []byte) []byte {
	b := make([]byte, 4+1+len(body))
	copy(b, relayMagic)
	b[4] = typ
	copy(b[5:], body)
	return b
}

func udpToPCBody(port int, payload []byte) []byte {
	b := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(b[:2], uint16(port))
	copy(b[2:], payload)
	return b
}

// sendRelayFrame wraps one frame in a raw UDP datagram to the PC helper and
// sends it through the existing XOR/UDP NatPierce data channel.
func (r *relayState) sendRelayFrame(typ byte, body []byte) error {
	r.c.mu.RLock()
	t := r.c.tun
	active := r.c.state.TunnelActive
	clientIP := parseIPv4(r.c.state.TunnelClientIP)
	serverIP := parseIPv4(r.c.state.TunnelServerIP)
	r.c.mu.RUnlock()
	if t == nil || !active || clientIP == nil || serverIP == nil {
		return errors.New("NatPierce tunnel is not active")
	}
	pkt := buildRelayIPv4UDP(clientIP, serverIP, relaySourcePort, relayHelperPort, relayFrame(typ, body))
	if r.c.TunnelWritePacket(pkt) < 0 {
		r.errs.Add(1)
		return errors.New("tunnel rejected relay packet")
	}
	r.sent.Add(1)
	return nil
}

// kcpConn adapts one KCP conversation to net.Conn. KCP handles TCP-like
// reliability; its packets are themselves carried in raw relayFrameKCP
// datagrams through sendRelayFrame.
type kcpConn struct {
	mu            sync.Mutex
	cond          *sync.Cond
	kcp           *kcp.KCP
	output        func([]byte)
	closed        bool
	readBuf       []byte
	readDeadline  time.Time
	writeDeadline time.Time
}

type relayAddr string

func (a relayAddr) Network() string { return "natpierce-relay" }
func (a relayAddr) String() string  { return string(a) }

func newKCPConn(conv uint32, output func([]byte)) *kcpConn {
	kc := &kcpConn{output: output}
	kc.cond = sync.NewCond(&kc.mu)
	kc.kcp = kcp.NewKCP(conv, func(buf []byte, size int) {
		if size <= 0 {
			return
		}
		pkt := append([]byte(nil), buf[:size]...)
		kc.output(pkt)
	})
	kc.kcp.SetMtu(relayMTU)
	kc.kcp.NoDelay(1, 5, 2, 1)
	kc.kcp.WndSize(512, 512)
	return kc
}

func (k *kcpConn) startTicker(stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(5 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				k.mu.Lock()
				if !k.closed {
					k.kcp.Update()
					k.cond.Broadcast()
				}
				k.mu.Unlock()
			}
		}
	}()
}

func (k *kcpConn) input(data []byte) {
	k.mu.Lock()
	if !k.closed {
		k.kcp.Input(append([]byte(nil), data...), kcp.IKCP_PACKET_REGULAR, true)
		k.cond.Broadcast()
	}
	k.mu.Unlock()
}

func (k *kcpConn) Read(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for {
		if len(k.readBuf) > 0 {
			n := copy(p, k.readBuf)
			k.readBuf = k.readBuf[n:]
			return n, nil
		}
		if k.closed {
			return 0, io.EOF
		}
		if !k.readDeadline.IsZero() && !time.Now().Before(k.readDeadline) {
			return 0, timeoutErr{}
		}
		if size := k.kcp.PeekSize(); size > 0 {
			buf := make([]byte, size)
			if n := k.kcp.Recv(buf); n > 0 {
				k.readBuf = append(k.readBuf[:0], buf[:n]...)
				continue
			}
		}
		if !k.readDeadline.IsZero() {
			// Wake periodically so a read deadline cannot be missed while the
			// KCP receive queue is empty and no packets arrive.
			k.cond.Broadcast()
			k.mu.Unlock()
			d := time.Until(k.readDeadline)
			if d > 10*time.Millisecond {
				d = 10 * time.Millisecond
			}
			if d > 0 {
				time.Sleep(d)
			}
			k.mu.Lock()
			continue
		}
		k.cond.Wait()
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "relay deadline exceeded" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func (k *kcpConn) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	total := 0
	mss := relayMTU - 24
	for len(p) > 0 {
		if k.closed {
			return total, io.ErrClosedPipe
		}
		if !k.writeDeadline.IsZero() && !time.Now().Before(k.writeDeadline) {
			return total, timeoutErr{}
		}
		n := len(p)
		if n > mss {
			n = mss
		}
		if k.kcp.Send(p[:n]) >= 0 {
			total += n
			p = p[n:]
		} else {
			// KCP send queue is full. Let the 5 ms update ticker drain it.
			k.kcp.Update()
			k.cond.Wait()
		}
	}
	k.kcp.Update()
	return total, nil
}

func (k *kcpConn) Close() error {
	k.mu.Lock()
	if !k.closed {
		k.closed = true
		k.cond.Broadcast()
	}
	k.mu.Unlock()
	return nil
}

func (k *kcpConn) LocalAddr() net.Addr  { return relayAddr("phone") }
func (k *kcpConn) RemoteAddr() net.Addr { return relayAddr("pc-helper") }
func (k *kcpConn) SetDeadline(t time.Time) error {
	k.mu.Lock()
	k.readDeadline, k.writeDeadline = t, t
	k.cond.Broadcast()
	k.mu.Unlock()
	return nil
}
func (k *kcpConn) SetReadDeadline(t time.Time) error {
	k.mu.Lock()
	k.readDeadline = t
	k.cond.Broadcast()
	k.mu.Unlock()
	return nil
}
func (k *kcpConn) SetWriteDeadline(t time.Time) error {
	k.mu.Lock()
	k.writeDeadline = t
	k.mu.Unlock()
	return nil
}

func relayMuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 1
	cfg.KeepAliveInterval = 3 * time.Second
	cfg.KeepAliveTimeout = 18 * time.Second
	cfg.MaxFrameSize = 32768
	cfg.MaxReceiveBuffer = 4 << 20
	cfg.MaxStreamBuffer = 256 << 10
	return cfg
}

// StartRelay starts loopback Windows-style TCP/UDP listeners for Moonlight.
// It must be called after Penetrate succeeded and while the app is foreground.
func (c *Client) StartRelay() bool {
	c.mu.Lock()
	if c.relay != nil {
		c.mu.Unlock()
		return true
	}
	if c.tun == nil || !c.state.TunnelActive || parseIPv4(c.state.TunnelClientIP) == nil || parseIPv4(c.state.TunnelServerIP) == nil {
		c.mu.Unlock()
		return false
	}
	r := &relayState{c: c, stop: make(chan struct{}), done: make(chan struct{}), udpM: map[int]*relayUDPListener{}, open: true}
	c.relay = r
	c.mu.Unlock()

	r.kc = newKCPConn(rand.Uint32(), func(pkt []byte) {
		if err := r.sendRelayFrame(relayFrameKCP, pkt); err != nil {
			r.errs.Add(1)
		}
	})
	r.kc.startTicker(r.stop)
	sess, err := smux.Client(r.kc, relayMuxConfig())
	if err != nil {
		c.relayFail(r, "smux client: "+err.Error())
		return false
	}
	r.mux = sess

	// TCP: HTTP 47989, HTTPS 47984, RTSP 48010.
	for _, port := range relayTCPPorts {
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			c.relayFail(r, fmt.Sprintf("listen TCP %d: %v", port, err))
			return false
		}
		r.tcpL = append(r.tcpL, ln)
		go r.acceptTCP(ln, port)
	}
	// UDP: video 47998, control/input 47999, audio 48000.
	for _, port := range relayUDPPorts {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
		if err != nil {
			c.relayFail(r, fmt.Sprintf("listen UDP %d: %v", port, err))
			return false
		}
		_ = conn.SetReadBuffer(2 << 20)
		l := &relayUDPListener{port: port, conn: conn}
		r.udpM[port] = l
		go r.readLocalUDP(l)
	}
	go r.readTunnelStream()
	r.last.Store("listening on 127.0.0.1 (TCP 47989/47984/48010, UDP 47998/47999/48000)")
	c.logf("relay: %s", r.last.Load().(string))
	return true
}

func (c *Client) relayFail(r *relayState, msg string) {
	r.last.Store("relay failed: " + msg)
	c.logf("relay: %s", msg)
	c.closeRelay(r)
	c.mu.Lock()
	if c.relay == r {
		c.relay = nil
	}
	c.mu.Unlock()
}

func (c *Client) closeRelay(r *relayState) {
	r.mu.Lock()
	if !r.open {
		r.mu.Unlock()
		return
	}
	r.open = false
	close(r.stop)
	lns := append([]net.Listener(nil), r.tcpL...)
	udps := make([]*relayUDPListener, 0, len(r.udpM))
	for _, u := range r.udpM {
		udps = append(udps, u)
	}
	r.mu.Unlock()
	for _, ln := range lns {
		_ = ln.Close()
	}
	for _, u := range udps {
		_ = u.conn.Close()
	}
	if r.mux != nil {
		_ = r.mux.Close()
	}
	if r.kc != nil {
		_ = r.kc.Close()
	}
}

// StopRelay tears down all loopback listeners and the reliable stream.
func (c *Client) StopRelay() {
	c.mu.Lock()
	r := c.relay
	c.relay = nil
	c.mu.Unlock()
	if r != nil {
		c.closeRelay(r)
		r.last.Store("relay stopped")
	}
}

// RelayStats reports frame-level relay activity for on-device diagnostics.
func (c *Client) RelayStats() string {
	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if r == nil {
		return "relay inactive"
	}
	last, _ := r.last.Load().(string)
	if r.mux == nil || r.mux.IsClosed() {
		return "relay closed"
	}
	return fmt.Sprintf("relay ready; %s; tunnel-frames tx=%d rx=%d errors=%d", last, r.sent.Load(), r.recv.Load(), r.errs.Load())
}

func (r *relayState) readTunnelStream() {
	for {
		select {
		case <-r.stop:
			return
		default:
		}
		pkt := r.c.TunnelReadPacket(100)
		if len(pkt) == 0 {
			continue
		}
		_, sp, dp, payload, ok := parseRelayIPv4UDP(pkt)
		if !ok || sp != relayHelperPort || dp != relaySourcePort || len(payload) < 5 || string(payload[:4]) != relayMagic {
			continue
		}
		r.recv.Add(1)
		typ, body := payload[4], payload[5:]
		switch typ {
		case relayFrameKCP:
			r.kc.input(body)
		case relayFrameUDPToPhone:
			if len(body) < 2 {
				continue
			}
			port := int(binary.BigEndian.Uint16(body[:2]))
			if l := r.udpM[port]; l != nil {
				if a := l.getClient(); a != nil {
					_, _ = l.conn.WriteToUDP(body[2:], a)
				}
			}
		}
	}
}

func (r *relayState) readLocalUDP(l *relayUDPListener) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := l.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		l.setClient(addr)
		// One Moonlight UDP datagram -> one relay datagram -> one helper UDP
		// datagram. No retransmission or reordering happens here.
		if err := r.sendRelayFrame(relayFrameUDPToPC, udpToPCBody(l.port, buf[:n])); err != nil {
			r.errs.Add(1)
			continue
		}
		r.last.Store(fmt.Sprintf("last UDP %d bytes, port %d", n, l.port))
	}
}

func (r *relayState) acceptTCP(ln net.Listener, port int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			stream, err := r.mux.OpenStream()
			if err != nil {
				r.errs.Add(1)
				return
			}
			defer stream.Close()
			var portBuf [2]byte
			binary.BigEndian.PutUint16(portBuf[:], uint16(port))
			if _, err := stream.Write(portBuf[:]); err != nil {
				r.errs.Add(1)
				return
			}
			r.last.Store(fmt.Sprintf("TCP %d connected via helper", port))
			bridgeTCP(conn.(*net.TCPConn), stream)
		}()
	}
}

// Human-readable helper for relay logs.
func relayAddresses(c *Client) string {
	s := c.Snapshot()
	return strings.Join([]string{s.TunnelClientIP, s.TunnelServerIP}, " -> ")
}

// CheckSunshine verifies the complete loopback -> smux -> helper -> Sunshine path.
func (c *Client) CheckSunshine() bool {
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get("http://127.0.0.1:47989/serverinfo")
	if err != nil {
		c.logf("relay: serverinfo: %v", err)
		return false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	return err == nil && resp.StatusCode == 200 && bytes.Contains(body, []byte("<appversion>"))
}

// A client FIN can precede the server's reply. Keep the reverse path alive
// until the server finishes, even if the request writer has already exited.
type halfConn interface {
	net.Conn
	CloseWrite() error
}

func bridgeTCP(client, server halfConn) {
	done := make(chan bool, 2)
	go func() {
		_, err := io.Copy(server, client)
		if err == nil {
			err = server.CloseWrite()
		}
		done <- err == nil
	}()
	go func() {
		_, _ = io.Copy(client, server)
		_ = client.CloseWrite()
		done <- false
	}()
	if <-done {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
	}
}
