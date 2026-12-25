package core

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The mobile data plane uses a repeating XOR key made from a six-byte protocol
// salt and the peer UID published by @cspcid.  This is obfuscation embedded in
// the mobile data plane, not a modern AEAD; the control-plane AES remains a
// separate layer.
const mobileXorSalt = "820622"

const (
	tunnelNone int64 = iota
	tunnelConnected
)

type udpDatagram struct {
	conn  *net.UDPConn
	label string
	data  []byte
	addr  *net.UDPAddr
}

type mappingState struct {
	phase       byte
	label       string
	conn        *net.UDPConn
	remote      *net.UDPAddr
	attempts    int
	nextAttempt time.Time
}

type tunnelSession struct {
	c *Client

	code      string
	password  string
	authToken string
	pcname    string
	userID    string
	pcid      string
	username  string

	mainConn  *net.UDPConn
	lanConn   *net.UDPConn
	mainPort  int
	lanPort   int
	localIP   string
	mappedIP  string
	mappedPt  int
	cellular  bool
	nextStage <-chan time.Time

	dg     chan udpDatagram
	cancel chan struct{}
	closed atomic.Bool
	once   sync.Once

	remoteUID string
	key       []byte

	natActive     bool
	lanPeers      []*net.UDPAddr
	lanRetries    int
	natStarted    time.Time
	natAttempts   int
	probeNext     <-chan time.Time
	probeMu       sync.Mutex
	probes        []*net.UDPConn
	natCandidates []string
	natPort       int
	mobileBase    int

	mapping *mappingState

	activeMu sync.RWMutex
	active   bool
	conn     *net.UDPConn
	label    string
	peer     *net.UDPAddr
	clientIP string
	serverIP string

	rxCh chan []byte

	statMu sync.Mutex
	rxPkts int64
	txPkts int64
	rxIP   int64
	txIP   int64
}

func (c *Client) logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	c.mu.Lock()
	c.logs = appendLimited(c.logs, line)
	c.mu.Unlock()
}

// penetrate authenticates one target code and runs the mobile NAT traversal
// state machine. It returns 1 when the UDP data channel is ready.
func (c *Client) penetrate(code, password string) int64 {
	code = strings.TrimSpace(code)
	if code == "" {
		return ErrConnect
	}
	c.mu.Lock()
	if !c.state.LoggedIn {
		c.mu.Unlock()
		return ErrConnect
	}
	if c.tun != nil {
		c.mu.Unlock()
		return 0
	}
	t := &tunnelSession{
		c:         c,
		code:      code,
		password:  password,
		authToken: c.authToken,
		pcname:    c.pcname,
		userID:    c.state.Session,
		pcid:      c.state.PCID,
		username:  c.username,
		dg:        make(chan udpDatagram, 512),
		cancel:    make(chan struct{}),
		// The Moonlight relay can receive a burst of realtime game datagrams.
		// Keep enough headroom for a keyframe burst until its consumer drains it.
		rxCh:       make(chan []byte, 4096),
		natStarted: time.Time{},
	}
	c.tun = t
	c.state.TunnelActive = false
	c.state.TunnelServerIP = ""
	c.state.TunnelClientIP = ""
	c.state.TunnelServerCIDR = ""
	c.state.HoleAddr = ""
	c.state.XorKey = nil
	c.mu.Unlock()

	result := t.run()
	if result != tunnelConnected {
		t.close(false)
		c.mu.Lock()
		if c.tun == t {
			c.tun = nil
			c.state.TunnelActive = false
		}
		c.mu.Unlock()
		return result
	}
	return 1
}

// drainEvents removes control frames that predate this penetration attempt.
func (t *tunnelSession) drainEvents() {
	for {
		select {
		case <-t.c.events:
		default:
			return
		}
	}
}

// A short directory ID uses the authenticated account route. An eight-digit
// access code uses a separate command and optional connection password.
func (t *tunnelSession) rendezvousRequest(first, second int, ips, lan string) string {
	command, conPwd, account := "@zjOK", "", ""
	if len(t.code) < 8 {
		command, account = "@zjok", t.authToken
	} else if t.password != "" {
		h := md5.Sum([]byte(t.password))
		conPwd = hex.EncodeToString(h[:])
	}
	return "@con|" + command + "|" + t.userID + "|" + conPwd + "|2|" + t.code + "|" +
		strconv.Itoa(first) + "|" + strconv.Itoa(second) + "|" + ips + "|" + account + "|" + lan + "|!"
}

func (t *tunnelSession) run() int64 {
	// Directory connections receive the remote identity in the PC info
	// response, before rendezvous. Access codes receive it via @cspcid.
	if len(t.code) < 8 {
		info := strings.Split(t.c.PCInfo(t.code), "|")
		if len(info) < 3 || (info[0] != "@info" && info[0] != "@pcinfo") ||
			info[1] != t.code {
			t.c.logf("tunnel: directory host information unavailable")
			return -6
		}
		t.setRemoteIdentity(info[1])
	}
	t.c.logf("tunnel: begin target=%s", t.code)
	t.drainEvents()

	// A random local port is kept open for the whole handshake and becomes the
	// data socket. Keeping the same socket preserves the NAT binding exactly.
	mainConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.c.logf("tunnel: main UDP bind failed: %v", err)
		return -9
	}
	_ = mainConn.SetReadBuffer(4 << 20)
	t.mainConn = mainConn
	t.mainPort = mainConn.LocalAddr().(*net.UDPAddr).Port

	// The cellular interface can remain up after joining Wi-Fi. Ask the
	// routing table on each negotiation, even with an older control socket.
	t.c.mu.RLock()
	control := t.c.conn
	t.c.mu.RUnlock()
	bindIP := net.IPv4zero
	if control != nil {
		if remote, ok := control.RemoteAddr().(*net.TCPAddr); ok {
			if ip := routeIPv4(remote); ip != nil {
				bindIP = ip
			}
		}
	}
	lanConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP})
	if err != nil {
		t.c.logf("tunnel: LAN UDP bind failed: %v", err)
		return -9
	}
	_ = lanConn.SetReadBuffer(4 << 20)
	t.lanConn = lanConn
	t.lanPort = lanConn.LocalAddr().(*net.UDPAddr).Port
	if !bindIP.IsUnspecified() {
		t.localIP = bindIP.String()
	} else {
		t.localIP = primaryLocalIPv4()
	}
	t.c.logf("tunnel: route selected local=%s", t.localIP)
	t.cellular = cellularIPv4(t.localIP)
	t.mappedIP, t.mappedPt = discoverMappedUDP(mainConn)
	var low, high int
	if t.cellular {
		hosts := t.c.Snapshot().ProbeHosts
		t.mobileBase = t.c.nextMobileBlock() + 1
		if len(hosts) >= 2 {
			measurement, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: t.mobileBase - 1})
			if err == nil {
				low, high = measureMobilePorts(measurement, hosts[:2])
				measurement.Close()
			} else {
				low, high = measureMobilePorts(mainConn, hosts[:2])
			}
		}
		t.c.logf("tunnel: cellular port observations %d/%d", low, high)
	}

	go readUDP(t.mainConn, "main", t.dg, t.cancel)
	go readUDP(t.lanConn, "lan", t.dg, t.cancel)

	mappedPort := t.mainPort
	iplist := "0"
	if t.mappedPt > 0 {
		mappedPort = t.mappedPt
	}
	if t.mappedIP != "" {
		iplist = t.mappedIP
	}
	lanAdv := ""
	if t.localIP != "" {
		lanAdv = net.JoinHostPort(t.localIP, strconv.Itoa(t.lanPort))
	}

	secondPort := mappedPort
	if low > 0 && high > 0 {
		mappedPort, secondPort = low, high
	}
	req := t.rendezvousRequest(mappedPort, secondPort, iplist, lanAdv)
	t.c.logf("tunnel: request target=%s local=%d mapped=%s:%d lan=%s", t.code, t.mainPort, t.mappedIP, t.mappedPt, lanAdv)
	if err := t.c.writeEncrypted(req); err != nil {
		t.c.logf("tunnel: request write failed: %v", err)
		return -2
	}

	deadline := time.Now().Add(30 * time.Second)
	routeCheck := time.NewTicker(time.Second)
	defer routeCheck.Stop()
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	heartbeat := time.Now().Add(8 * time.Second)
	for {
		now := time.Now()
		if now.After(deadline) {
			t.c.logf("tunnel: timed out")
			return -1
		}
		select {
		case raw := <-t.c.events:
			if done, code := t.onControl(raw); done {
				return code
			}
		case d := <-t.dg:
			if done, code := t.onDatagram(d); done {
				return code
			}
		case <-routeCheck.C:
			if !t.c.Snapshot().LoggedIn {
				return -2
			}
			if t.c.RouteChanged() {
				t.c.logf("tunnel: interface changed during negotiation")
				return -102
			}
			if t.mapping == nil && len(t.lanPeers) > 0 && t.lanRetries < 4 {
				t.lanRetries++
				t.sendLANProbes()
			}
		case <-t.nextStage:
			t.nextStage = nil
			if t.mapping == nil && t.remoteUID != "" {
				if err := t.c.writeEncrypted(mobileStage2(t.remoteUID, t.mappedIP)); err != nil {
					return -2
				}
				t.c.logf("tunnel: cellular s2 sent")
			}
		case <-t.probeNext:
			t.sendNATProbes()
		case <-tick.C:
			now = time.Now()
			if t.mapping != nil && now.After(t.mapping.nextAttempt) {
				if t.mapping.attempts >= 12 {
					t.c.logf("tunnel: mapping phase %d exhausted", t.mapping.phase)
					return -9
				}
				if err := t.sendMappingCurrent(); err != nil {
					t.c.logf("tunnel: mapping resend failed: %v", err)
					return -9
				}
			}
			if now.After(heartbeat) && t.mapping != nil && t.mapping.phase == 3 {
				// Some server builds wait for the application XOR heartbeat
				// before they publish the final "ok". Sending a plain "2" is
				// idempotent; heartbeat is only started after full success.
				_ = t.sendMappingCurrent()
			}
		case <-t.cancel:
			return -3
		}
	}
}

func readUDP(conn *net.UDPConn, label string, out chan<- udpDatagram, cancel <-chan struct{}) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-cancel:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}
		d := udpDatagram{conn: conn, label: label, addr: addr, data: append([]byte(nil), buf[:n]...)}
		select {
		case out <- d:
		case <-cancel:
			return
		}
	}
}

// DialUDP selects an interface without transmitting a datagram.
func routeIPv4(remote *net.TCPAddr) net.IP {
	if remote == nil || remote.IP.To4() == nil || remote.IP.IsUnspecified() {
		return nil
	}
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: remote.IP, Port: remote.Port})
	if err != nil {
		return nil
	}
	defer c.Close()
	ip := c.LocalAddr().(*net.UDPAddr).IP.To4()
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	return ip
}

// Check the route to the actual control peer, not a generic connectivity host.
func (c *Client) RouteChanged() bool {
	c.mu.RLock()
	control := c.conn
	c.mu.RUnlock()
	if control == nil {
		return false
	}
	remote, ok := control.RemoteAddr().(*net.TCPAddr)
	local, valid := control.LocalAddr().(*net.TCPAddr)
	if !ok || !valid || local.IP.To4() == nil {
		return false
	}
	ip := routeIPv4(remote)
	return ip != nil && !ip.Equal(local.IP)
}

func primaryLocalIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.Contains(name, "natpierce") || strings.Contains(name, "wintun") ||
			strings.Contains(name, "utun") || strings.HasPrefix(name, "tun") ||
			strings.Contains(name, "ipsec") || strings.Contains(name, "docker") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
				return ip4.String()
			}
		}
	}
	return ""
}

// discoverMappedUDP performs a minimal RFC 5389 STUN binding request on the
// already-bound UDP socket. Failure is non-fatal: the peer still observes the
// source address of our actual nat1x probes.
func discoverMappedUDP(conn *net.UDPConn) (string, int) {
	servers := []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}
	for _, server := range servers {
		raddr, err := net.ResolveUDPAddr("udp4", server)
		if err != nil {
			continue
		}
		req := make([]byte, 20)
		binary.BigEndian.PutUint16(req[0:2], 0x0001)
		binary.BigEndian.PutUint32(req[4:8], 0x2112a442)
		_, _ = rand.Read(req[8:20])
		if _, err := conn.WriteToUDP(req, raddr); err != nil {
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		buf := make([]byte, 800)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if n < 20 || from.Port != raddr.Port || binary.BigEndian.Uint16(buf[0:2]) != 0x0101 ||
				binary.BigEndian.Uint32(buf[4:8]) != 0x2112a442 || !bytes.Equal(buf[8:20], req[8:20]) {
				continue
			}
			ip, port := parseSTUNMapped(buf[:n])
			_ = conn.SetReadDeadline(time.Time{})
			if ip != "" {
				return ip, port
			}
		}
		_ = conn.SetReadDeadline(time.Time{})
	}
	return "", 0
}

func parseSTUNMapped(pkt []byte) (string, int) {
	if len(pkt) < 20 {
		return "", 0
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	end := 20 + msgLen
	if end > len(pkt) {
		end = len(pkt)
	}
	for pos := 20; pos+4 <= end; {
		typ := binary.BigEndian.Uint16(pkt[pos : pos+2])
		l := int(binary.BigEndian.Uint16(pkt[pos+2 : pos+4]))
		val := pos + 4
		if val+l > end {
			break
		}
		v := pkt[val : val+l]
		if (typ == 0x0020 || typ == 0x0001) && len(v) >= 8 && v[1] == 1 {
			xport := binary.BigEndian.Uint16(v[2:4])
			port := int(xport)
			var ip [4]byte
			copy(ip[:], v[4:8])
			if typ == 0x0020 {
				port ^= 0x2112
				ip[0] ^= 0x21
				ip[1] ^= 0x12
				ip[2] ^= 0xa4
				ip[3] ^= 0x42
			}
			return net.IP(ip[:]).String(), port
		}
		pos = val + ((l + 3) &^ 3)
	}
	return "", 0
}

func looksLikeIPList(s string) bool {
	if !strings.Contains(s, ".") || strings.Contains(s, "|") {
		return false
	}
	for _, part := range strings.Split(s, ";") {
		if part == "" {
			continue
		}
		host := part
		if h, _, err := net.SplitHostPort(part); err == nil {
			host = h
		}
		if net.ParseIP(host) == nil {
			return false
		}
	}
	return true
}

func splitIPList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" || part == "0" {
			continue
		}
		if h, _, err := net.SplitHostPort(part); err == nil {
			part = h
		}
		if ip := net.ParseIP(part); ip != nil && ip.To4() != nil {
			out = append(out, ip.To4().String())
		}
	}
	return out
}

func (t *tunnelSession) setRemoteIdentity(uid string) {
	t.remoteUID = uid
	t.key = append([]byte(mobileXorSalt), []byte(t.remoteUID)...)
	t.c.mu.Lock()
	t.c.state.XorKey = append([]byte(nil), t.key...)
	t.c.mu.Unlock()
	t.c.logf("tunnel: peer UID acquired, XOR session key ready")
}

func (t *tunnelSession) onControl(raw string) (bool, int64) {
	fields := strings.Split(strings.TrimSuffix(raw, "!"), "|")
	if len(fields) == 0 {
		return false, 0
	}
	cmd := fields[0]
	switch cmd {
	case "@cspcid":
		if len(fields) >= 2 && fields[1] != "" {
			t.setRemoteIdentity(fields[1])
		}
	case "@lan":
		if len(fields) >= 2 {
			t.onLANAdvertisement(fields[1])
		}
	case "@n1x":
		return t.onN1X(fields)
	case "@n11":
		// Accept both staged and direct endpoint offers.
		for i := 1; i+1 < len(fields); i++ {
			if !looksLikeIPList(fields[i]) {
				continue
			}
			ips, port := splitIPList(fields[i]), atoiPort(fields[i+1])
			if len(ips) > 0 && port > 0 {
				t.c.logf("tunnel: n11 endpoint port=%d", port)
				t.startNATProbes(ips, port)
				return false, 0
			}
		}
		t.c.logf("tunnel: n11 no endpoint fields=%d", len(fields))
	case "@ccerr":
		t.c.logf("tunnel: peer negotiation failed (@ccerr)")
		return true, -9
	case "@cserr":
		if len(fields) >= 2 && fields[1] == "natx" {
			return true, -10
		}
		if len(fields) >= 2 && fields[1] == "nomap" {
			return true, -8
		}
		return true, -4
	case "@stop":
		return true, -3
	case "@csout":
		return true, -1
	case "@nopen":
		return true, -2
	case "@client":
		return true, -21
	case "@conpwd":
		return true, -11
	case "@umax":
		return true, -12
	case "@nouser":
		return true, -6
	case "@csbusy", "@csubsy":
		t.c.logf("tunnel: target busy")
		return true, -5
	case "@vipend":
		return true, -13
	case "@ccerr|@nomap":
		return true, -8
	}
	return false, 0
}

func atoiPort(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 || n > 65535 {
		return 0
	}
	return n
}

func (t *tunnelSession) onLANAdvertisement(field string) {
	msg := strings.TrimSpace(field)
	i := strings.LastIndex(msg, ":")
	if i <= 0 {
		return
	}
	port := atoiPort(msg[i+1:])
	ips := splitIPList(msg[:i])
	t.c.logf("tunnel: LAN offer port=%d candidates=%d", port, len(ips))
	if t.mapping != nil || port == 0 {
		return
	}
	// natlan's public server handshake is symmetric. The desktop server sends
	// "CS" to our advertised LAN listener; answering "CC" is enough to publish
	// both endpoints. We also send a CS probe to every advertised candidate so
	// a peer that is waiting for our first packet makes progress.
	t.lanPeers = nil
	for _, ip := range ips {
		t.lanPeers = append(t.lanPeers, &net.UDPAddr{IP: net.ParseIP(ip), Port: port})
	}
	t.sendLANProbes()
}

func (t *tunnelSession) sendLANProbes() {
	for _, addr := range t.lanPeers {
		_, _ = t.lanConn.WriteToUDP([]byte("CS"), addr)
	}
}

func (t *tunnelSession) onN1X(fields []string) (bool, int64) {
	if len(fields) < 3 {
		return false, 0
	}
	op := fields[1]
	if op == "s3" || op == "c4" {
		t.c.logf("tunnel: nat1x stop stage %s", op)
		return true, -3
	}
	if op != "s1" && op != "c1" {
		return false, 0
	}
	args := fields[2:]
	candIdx, port := -1, 0
	for i, a := range args {
		if looksLikeIPList(a) {
			candIdx = i
			break
		}
	}
	if candIdx >= 0 {
		// In the received handler contract the port follows the list. In the
		// sender-order form it precedes the list; accept either representation.
		if candIdx+1 < len(args) {
			port = atoiPort(args[candIdx+1])
		}
		if port == 0 {
			for i := candIdx - 1; i >= 0; i-- {
				if p := atoiPort(args[i]); p > 0 {
					port = p
					break
				}
			}
		}
	} else {
		// Fallback for a single-address list sent without dots that still
		// contains an address after cloud normalization.
		for _, a := range args {
			if strings.Contains(a, ":") && !strings.Contains(a, "|") {
				if h, ps, err := net.SplitHostPort(a); err == nil && net.ParseIP(h) != nil {
					if p := atoiPort(ps); p > 0 {
						_, port = h, p
						args = []string{h}
						candIdx = 0
						break
					}
				}
			}
		}
	}
	if candIdx < 0 {
		t.c.logf("tunnel: nat1x %s could not parse candidates", op)
		return false, 0
	}
	cands := splitIPList(args[candIdx])
	if len(cands) == 0 || port == 0 {
		t.c.logf("tunnel: nat1x %s candidates=%d port=%d", op, len(cands), port)
		return false, 0
	}
	if op == "s1" && t.cellular && !t.natActive && t.mapping == nil {
		// Android uses a separate block of local sockets after mapping discovery.
		t.nextStage = time.After(450 * time.Millisecond)
	}
	t.startNATProbes(cands, port)
	return false, 0
}

// Measure from the port immediately preceding the punch sockets. Advance
// the block on retries, while preserving the same client login.
func (c *Client) nextMobileBlock() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nextMobilePort < 30000 || c.nextMobilePort > 34899 {
		var b [2]byte
		_, _ = rand.Read(b[:])
		c.nextMobilePort = 30000 + int(binary.BigEndian.Uint16(b[:]))%4800
	}
	start := c.nextMobilePort
	c.nextMobilePort += 101
	return start
}

func (t *tunnelSession) startNATProbes(cands []string, port int) {
	if t.natActive || t.mapping != nil {
		return
	}
	t.natActive = true
	t.natStarted = time.Now()
	t.natAttempts = 0

	if t.cellular {
		if t.mobileBase == 0 {
			t.mobileBase = t.c.nextMobileBlock() + 1
		}
		t.c.logf("tunnel: cellular probe block=%d", t.mobileBase)
	}
	t.natCandidates = append([]string(nil), cands...)
	t.natPort = port
	t.c.logf("tunnel: nat hole probing candidates=%d port=%d", len(cands), port)
	t.sendNATProbes()
}

// Only the negotiation loop advances the sweep. Keep readers alive after
// the final send so that delayed cellular replies can still win.
func (t *tunnelSession) sendNATProbes() {
	t.probeNext = nil
	if !t.natActive || t.closed.Load() {
		return
	}
	i := t.natAttempts
	t.natAttempts++
	if t.natAttempts < 100 {
		t.probeNext = time.After(2 * time.Millisecond)
	}
	conn := t.mainConn
	if i > 0 || t.mobileBase != 0 {
		port := t.mainPort + i
		if t.mobileBase != 0 {
			port = t.mobileBase + i
		}
		if port > 65535 {
			port = 49152 + port - 65536
		}
		var err error
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
		if err != nil {
			return
		}
		t.probeMu.Lock()
		if t.closed.Load() {
			t.probeMu.Unlock()
			conn.Close()
			return
		}
		t.probes = append(t.probes, conn)
		t.probeMu.Unlock()
		go readUDP(conn, "nat"+strconv.Itoa(i), t.dg, t.cancel)
	}
	for _, ip := range t.natCandidates {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		for off := 0; off <= 5 && t.natPort+off <= 65535; off++ {
			dst := &net.UDPAddr{IP: parsed, Port: t.natPort + off}
			_, _ = conn.WriteToUDP(nil, dst)
			if !t.cellular {
				_, _ = conn.WriteToUDP([]byte{'0'}, dst)
			}
		}
	}
}

func (t *tunnelSession) releaseProbes(keep *net.UDPConn) {
	t.probeMu.Lock()
	defer t.probeMu.Unlock()
	var retained []*net.UDPConn
	for _, c := range t.probes {
		if c == keep {
			retained = append(retained, c)
		} else {
			c.Close()
		}
	}
	t.probes = retained
}

func sameAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}

func (t *tunnelSession) startMapping(label string, conn *net.UDPConn, remote *net.UDPAddr) {
	if t.mapping != nil || remote == nil {
		return
	}
	t.natActive = false
	t.probeNext = nil
	t.releaseProbes(conn)
	_ = conn.SetReadBuffer(4 << 20)
	t.c.logf("tunnel: selected %s after %d probe sockets", label, t.natAttempts)
	m := &mappingState{phase: 1, label: label, conn: conn, remote: &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port}}
	t.mapping = m
	if err := t.sendMappingCurrent(); err != nil {
		t.c.logf("tunnel: mapping send 0 failed: %v", err)
	}
}

func (t *tunnelSession) sendMappingCurrent() error {
	m := t.mapping
	if m == nil {
		return errors.New("no mapping")
	}
	var payload []byte
	switch m.phase {
	case 1:
		payload = []byte("0")
	case 2:
		payload = []byte("1")
	case 3:
		payload = []byte("2")
	default:
		return nil
	}
	m.attempts++
	m.nextAttempt = time.Now().Add(300 * time.Millisecond)
	_, err := m.conn.WriteToUDP(payload, m.remote)
	return err
}

func (t *tunnelSession) onDatagram(d udpDatagram) (bool, int64) {
	if d.addr == nil {
		return false, 0
	}
	if d.label == "lan" || (t.mapping != nil && d.label == t.mapping.label) {
		show := d.data
		if len(show) > 24 {
			show = show[:24]
		}
		t.c.logf("tunnel: udp %s from %s len=%d head=%q", d.label, d.addr.String(), len(d.data), string(show))
	}
	if d.label == "lan" && bytes.Equal(d.data, []byte("CS")) {
		// A multihomed desktop may send CS from several interfaces.
		// Confirm only the endpoint selected for the mapping exchange.
		if t.mapping != nil && (t.mapping.label != "lan" || !sameAddr(t.mapping.remote, d.addr)) {
			return false, 0
		}
		_, _ = t.lanConn.WriteToUDP([]byte("CC"), d.addr)
		t.startMapping("lan", t.lanConn, d.addr)
		return false, 0
	}
	if t.mapping != nil && d.label == t.mapping.label && sameAddr(d.addr, t.mapping.remote) {
		return t.onMappingDatagram(d.data)
	}
	if t.natActive && d.conn != nil && (d.label == "main" || strings.HasPrefix(d.label, "nat")) && t.remoteUID != "" {
		senderIP := d.addr.IP.String()
		show := d.data
		if len(show) > 24 {
			show = show[:24]
		}
		t.c.logf("tunnel: nat udp from %s len=%d head=%q", d.addr.String(), len(d.data), string(show))
		allowed := false
		for _, ip := range t.natCandidates {
			if ip == senderIP {
				allowed = true
				break
			}
		}
		if !allowed {
			return false, 0
		}
		if len(d.data) == 0 || (len(d.data) == 1 && (d.data[0] == '0' || d.data[0] == '1')) {
			// Symmetric acknowledgement used by UDPTools.N11Recv: reflect the
			// peer UID it expects to see, then immediately enter mapping.
			_, _ = d.conn.WriteToUDP([]byte(t.remoteUID), d.addr)
			t.startMapping(d.label, d.conn, d.addr)
			return false, 0
		}
		if string(d.data) == t.remoteUID || (len(d.data) <= 32 && isPrintableASCII(d.data)) {
			t.startMapping(d.label, d.conn, d.addr)
		}
	}
	return false, 0
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func (t *tunnelSession) onMappingDatagram(data []byte) (bool, int64) {
	m := t.mapping
	switch m.phase {
	case 1:
		if len(data) == 0 || data[0] != '1' || string(data) == t.remoteUID {
			return false, 0
		}
		m.phase = 2
		m.attempts = 0
		_ = t.sendMappingCurrent()
	case 2:
		if len(data) == 0 || data[0] != '2' {
			return false, 0
		}
		body := string(data[1:])
		if body == "" {
			t.c.logf("tunnel: peer selected port-mapping mode, no VPN address")
			return true, -8
		}
		parts := strings.Split(body, "|")
		clientIP := strings.TrimSpace(parts[0])
		serverIP := ""
		cidr := ""
		if len(parts) > 1 {
			serverIP = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			cidr = strings.TrimSpace(parts[2])
		}
		if net.ParseIP(clientIP) == nil || net.ParseIP(serverIP) == nil {
			t.c.logf("tunnel: malformed VPN assignment")
			return true, -9
		}
		m.phase = 3
		m.attempts = 0
		_ = t.sendMappingCurrent()
		t.c.logf("tunnel: peer assigned client=%s server=%s", clientIP, serverIP)
		// Publish provisional addresses so the UI can display them.
		t.c.mu.Lock()
		t.c.state.TunnelClientIP = clientIP
		t.c.state.TunnelServerIP = serverIP
		t.c.state.TunnelServerCIDR = cidr
		t.c.mu.Unlock()
		t.activeMu.Lock()
		t.clientIP, t.serverIP = clientIP, serverIP
		t.activeMu.Unlock()
	case 3:
		if string(data) != "ok" {
			return false, 0
		}
		if len(t.key) == 0 {
			t.c.logf("tunnel: mapping ok without session key")
			return true, -9
		}
		t.activeMu.Lock()
		t.active = true
		t.conn = m.conn
		t.label = m.label
		t.peer = m.remote
		t.activeMu.Unlock()
		port := m.conn.LocalAddr().(*net.UDPAddr).Port
		t.c.mu.Lock()
		t.c.state.TunnelActive = true
		t.c.state.HoleAddr = m.remote.String()
		t.c.state.LocalPort = int64(port)
		if t.c.state.LocalIP == "" {
			t.c.state.LocalIP = t.localIP
		}
		t.c.state.LastError = ""
		t.c.mu.Unlock()
		t.c.logf("tunnel: mapping complete via %s local=%d remote=%s", m.label, port, m.remote.String())
		// Tell the cloud that the native side accepted the VPN handshake.
		success := "@con|@holeres|y|" + t.username + "【" + t.userID + "】|" + t.pcid + "|" + t.code + "|!"
		_ = t.c.writeEncrypted(success)
		go t.dataLoop()
		return true, tunnelConnected
	}
	return false, 0
}

func xorBytes(data, key []byte) []byte {
	out := append([]byte(nil), data...)
	if len(key) == 0 {
		return out
	}
	for i := range out {
		out[i] ^= key[i%len(key)]
	}
	return out
}

func parseIPv4(s string) net.IP {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return nil
	}
	return ip.To4()
}

func (t *tunnelSession) heartbeatPacket(connect bool) []byte {
	t.activeMu.RLock()
	clientIP := parseIPv4(t.clientIP)
	serverIP := parseIPv4(t.serverIP)
	key := append([]byte(nil), t.key...)
	t.activeMu.RUnlock()
	if clientIP == nil || serverIP == nil || len(key) == 0 {
		return nil
	}
	pkt := make([]byte, 20)
	if connect {
		copy(pkt, []byte{0x45, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x00, 0x00})
	} else {
		copy(pkt, []byte{0x45, 0x00, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00})
	}
	copy(pkt[12:16], clientIP)
	copy(pkt[16:20], serverIP)
	return xorBytes(pkt, key)
}

func (t *tunnelSession) sendHeartbeat(connect bool) {
	t.activeMu.RLock()
	active, conn, peer := t.active, t.conn, t.peer
	t.activeMu.RUnlock()
	if !active || conn == nil || peer == nil {
		return
	}
	if pkt := t.heartbeatPacket(connect); pkt != nil {
		_, _ = conn.WriteToUDP(pkt, peer)
	}
}

func (t *tunnelSession) dataLoop() {
	// The 20-byte probe wakes the server's VPN endpoint and confirms the port
	// after the plain 0/1/2/ok rendezvous.
	t.sendHeartbeat(true)
	ticker := time.NewTicker(1200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-t.cancel:
			return
		case <-ticker.C:
			t.sendHeartbeat(true)
		case d := <-t.dg:
			t.activeMu.RLock()
			active, label, peer, key := t.active, t.label, t.peer, append([]byte(nil), t.key...)
			t.activeMu.RUnlock()
			if !active || d.label != label || !sameAddr(d.addr, peer) {
				continue
			}
			plain := xorBytes(d.data, key)
			t.statMu.Lock()
			t.rxPkts++
			t.rxIP += int64(len(plain))
			t.statMu.Unlock()
			if bytes.Equal(plain, []byte{0, 0, 0}) {
				continue
			}
			if bytes.Equal(plain, []byte{1, 1, 1}) {
				t.c.logf("tunnel: disconnected by peer")
				t.c.tunnelLost(t)
				return
			}
			// Deliver complete raw IP packets to the in-app diagnostics or a
			// packet-tunnel consumer. Never retain unbounded data.
			select {
			case t.rxCh <- plain:
			default:
				select {
				case <-t.rxCh:
				default:
				}
				select {
				case t.rxCh <- plain:
				default:
				}
			}
		}
	}
}

func (t *tunnelSession) close(sendDisconnect bool) {
	t.once.Do(func() {
		if sendDisconnect {
			t.sendHeartbeat(false)
		}
		t.closed.Store(true)
		t.activeMu.Lock()
		t.active = false
		t.activeMu.Unlock()
		close(t.cancel)
		t.releaseProbes(nil)
		if t.mainConn != nil {
			_ = t.mainConn.Close()
		}
		if t.lanConn != nil {
			_ = t.lanConn.Close()
		}
	})
}

func (c *Client) tunnelLost(t *tunnelSession) {
	c.mu.Lock()
	if c.tun == t {
		c.tun = nil
		c.state.TunnelActive = false
		c.state.HoleAddr = ""
		c.state.TunnelServerIP = ""
		c.state.TunnelClientIP = ""
		c.state.TunnelServerCIDR = ""
		c.state.XorKey = nil
	}
	c.mu.Unlock()
	t.close(false)
}

// TunnelWritePacket sends one complete IP packet through the P2P data socket,
// applying the repeating XOR used by the data plane. It returns
// the number of plaintext bytes accepted, or -1 if no tunnel is active.
func (c *Client) TunnelWritePacket(data []byte) int64 {
	c.mu.RLock()
	t := c.tun
	active := c.state.TunnelActive
	c.mu.RUnlock()
	if t == nil || !active || len(data) == 0 || len(data) > 1600 {
		return -1
	}
	t.activeMu.RLock()
	conn, peer, key := t.conn, t.peer, append([]byte(nil), t.key...)
	t.activeMu.RUnlock()
	if conn == nil || peer == nil || len(key) == 0 {
		return -1
	}
	wire := xorBytes(data, key)
	if _, err := conn.WriteToUDP(wire, peer); err != nil {
		return -1
	}
	t.statMu.Lock()
	t.txPkts++
	t.txIP += int64(len(data))
	t.statMu.Unlock()
	return int64(len(data))
}

// TunnelReadPacket returns the next decrypted IP packet or nil on timeout.
// timeoutMS <= 0 polls without waiting.
func (c *Client) TunnelReadPacket(timeoutMS int64) []byte {
	c.mu.RLock()
	t := c.tun
	c.mu.RUnlock()
	if t == nil {
		return nil
	}
	if timeoutMS <= 0 {
		select {
		case pkt := <-t.rxCh:
			return pkt
		default:
			return nil
		}
	}
	timer := time.NewTimer(time.Duration(timeoutMS) * time.Millisecond)
	defer timer.Stop()
	select {
	case pkt := <-t.rxCh:
		return pkt
	case <-timer.C:
		return nil
	}
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func makeICMPEcho(clientIP, serverIP net.IP, seq uint16) []byte {
	pkt := make([]byte, 36)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(time.Now().UnixNano()))
	pkt[8] = 64
	pkt[9] = 1
	copy(pkt[12:16], clientIP.To4())
	copy(pkt[16:20], serverIP.To4())
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	pkt[20] = 8
	pkt[21] = 0
	binary.BigEndian.PutUint16(pkt[24:26], 0x4e50)
	binary.BigEndian.PutUint16(pkt[26:28], seq)
	copy(pkt[20+8:], []byte("natpiOS"))
	binary.BigEndian.PutUint16(pkt[22:24], ipChecksum(pkt[20:]))
	return pkt
}

func summarizeICMPReply(pkt []byte, clientIP, serverIP net.IP) (uint16, bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 1 {
		return 0, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 || !bytes.Equal(pkt[12:16], serverIP.To4()) || !bytes.Equal(pkt[16:20], clientIP.To4()) {
		return 0, false
	}
	if pkt[ihl] != 0 {
		return 0, false
	}
	return binary.BigEndian.Uint16(pkt[ihl+6 : ihl+8]), true
}

// TunnelSelfTest sends an actual ICMP echo request inside the XOR data tunnel
// and waits for the peer's IPv4/ICMP reply. This is an application-level proof
// that the negotiated P2P endpoint carries traffic end to end.
func (c *Client) TunnelSelfTest(timeoutMS int64) string {
	if timeoutMS <= 0 {
		timeoutMS = 4000
	}
	c.mu.RLock()
	t := c.tun
	active := c.state.TunnelActive
	c.mu.RUnlock()
	if t == nil || !active {
		return "not connected"
	}
	t.activeMu.RLock()
	clientIP := parseIPv4(t.clientIP)
	serverIP := parseIPv4(t.serverIP)
	peer := t.peer
	t.activeMu.RUnlock()
	if clientIP == nil || serverIP == nil || peer == nil {
		return "tunnel addresses not ready"
	}
	start := time.Now()
	// Wake/associate the data port, then send real IP traffic.
	t.sendHeartbeat(true)
	seq := uint16(time.Now().UnixNano())
	pkt := makeICMPEcho(clientIP, serverIP, seq)
	if c.TunnelWritePacket(pkt) < 0 {
		return "tunnel write failed"
	}
	// A pre-existing heartbeat response or unrelated packet may already be in
	// rxCh; keep looking until timeout for our exact ICMP classifier.
	deadline := time.NewTimer(time.Duration(timeoutMS) * time.Millisecond)
	defer deadline.Stop()
	var observed int
	for {
		select {
		case rx := <-t.rxCh:
			observed++
			if _, ok := summarizeICMPReply(rx, clientIP, serverIP); ok {
				elapsed := float64(time.Since(start).Microseconds()) / 1000.0
				t.statMu.Lock()
				rxP, txP, rxB, txB := t.rxPkts, t.txPkts, t.rxIP, t.txIP
				t.statMu.Unlock()
				return fmt.Sprintf("ok: ICMP echo reply from %s, rtt=%.2f ms, rx_packets=%d, tx_packets=%d, rx_bytes=%d, tx_bytes=%d", serverIP.String(), elapsed, rxP, txP, rxB, txB)
			}
		case <-deadline.C:
			return fmt.Sprintf("timeout: no ICMP echo reply from %s within %d ms (packets observed=%d)", serverIP.String(), timeoutMS, observed)
		case <-t.cancel:
			return "tunnel closed"
		}
	}
}

// TunnelStats returns a compact diagnostic string for the native UI.
func (c *Client) TunnelStats() string {
	c.mu.RLock()
	t := c.tun
	st := c.state
	c.mu.RUnlock()
	if t == nil {
		return fmt.Sprintf("active=%v hole=%q", st.TunnelActive, st.HoleAddr)
	}
	t.statMu.Lock()
	defer t.statMu.Unlock()
	return fmt.Sprintf("active=%v hole=%q local_port=%d rx_packets=%d tx_packets=%d rx_bytes=%d tx_bytes=%d", st.TunnelActive, st.HoleAddr, st.LocalPort, t.rxPkts, t.txPkts, t.rxIP, t.txIP)
}
