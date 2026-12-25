// Package core is a clean-room implementation of the NatPierce v1.06 mobile
// control-plane API. It intentionally uses only the Go standard library so it
// can be built for Windows/Linux for testing and bound for iOS with gomobile.
package core

import (
	"bufio"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"natpierce.local/core/internal/netcfg"
	"natpierce.local/core/internal/protocol"
)

// Login result codes used by the control protocol:
// Windows client. The mobile facade uses the same negative error families.
const (
	LoginOK            int64 = 1
	ErrBadCredentials  int64 = -1
	ErrTransport       int64 = -2
	ErrConnect         int64 = -3
	ErrAlreadyLoggedIn int64 = -4
	ErrServer          int64 = -5
	ErrExpired         int64 = -6
	ErrForceUpdate     int64 = -7
	ErrLoginTimeout    int64 = -10
	ErrNATDetection    int64 = -11
	ErrNotImplemented  int64 = -501
)

// Config controls the control-plane endpoint. New(nil) uses the built-in
// project protocol configuration.
type Config struct {
	ServerAddr string
	Key        []byte
	IV         []byte
	Version    string
	// LoginTimeout is the total wait for @csok or a terminal login error.
	// socket.Login2 uses 3s; the public mobile facade allows a little longer.
	LoginTimeout  time.Duration
	PCInfoTimeout time.Duration
	DialTimeout   time.Duration
}

// DefaultConfig returns production defaults.
func DefaultConfig() Config {
	return Config{
		ServerAddr:    netcfg.ServerAddr,
		Key:           []byte(netcfg.AESKey),
		IV:            []byte(netcfg.AESIV),
		Version:       netcfg.Version,
		LoginTimeout:  15 * time.Second,
		PCInfoTimeout: 3 * time.Second,
		DialTimeout:   10 * time.Second,
	}
}

// Peer is an online host entry advertised by the service.
type Peer struct {
	ID   string
	Name string
}

// State is a copyable snapshot of the mobile core's observable state.
type State struct {
	LoggedIn      bool
	PCID          string
	Session       string
	Identity      string
	LatestVersion string
	ExtraToken    string
	ProbeHosts    []string
	Peers         []Peer
	LastError     string
	LastEvent     string

	// Tunnel fields mirror the getters exposed by the Android native facade.
	// They remain empty until a tunnel negotiation is implemented or a test
	// injects a config.
	TunnelActive     bool
	TunnelServerIP   string
	TunnelClientIP   string
	TunnelServerCIDR string
	HoleAddr         string
	LocalIP          string
	LocalPort        int64
	XorKey           []byte
}

// Client is one control session. Methods are safe for concurrent use.
type Client struct {
	nextMobilePort int
	cfg            Config

	mu        sync.RWMutex
	conn      net.Conn
	reader    *bufio.Reader
	writeMu   sync.Mutex
	state     State
	username  string
	authToken string
	pcname    string
	lastTouch time.Time
	logs      []string

	loginCh  chan int64
	loginGen uint64
	closedCh chan struct{}

	pendingPCInfo chan string
	events        chan string

	tun   *tunnelSession
	relay *relayState
}

// New creates a client. A nil config means DefaultConfig().
func New(cfg *Config) *Client {
	c := DefaultConfig()
	if cfg != nil {
		c = *cfg
		if c.ServerAddr == "" {
			c.ServerAddr = netcfg.ServerAddr
		}
		if len(c.Key) == 0 {
			c.Key = []byte(netcfg.AESKey)
		}
		if len(c.IV) == 0 {
			c.IV = []byte(netcfg.AESIV)
		}
		if c.Version == "" {
			c.Version = netcfg.Version
		}
		if c.LoginTimeout <= 0 {
			c.LoginTimeout = 15 * time.Second
		}
		if c.PCInfoTimeout <= 0 {
			c.PCInfoTimeout = 3 * time.Second
		}
		if c.DialTimeout <= 0 {
			c.DialTimeout = 10 * time.Second
		}
	}
	c.Key = append([]byte(nil), c.Key...)
	c.IV = append([]byte(nil), c.IV...)
	return &Client{cfg: c, events: make(chan string, 512)}
}

// NormalizePCID mirrors the mobile app.Login path: a numeric identifier is
// used verbatim; otherwise the value is treated as an AES-encrypted persisted
// identifier and decrypted. Empty values become "0".
func NormalizePCID(raw string, key, iv []byte) string {
	if raw == "" {
		return "0"
	}
	if _, err := strconv.Atoi(raw); err == nil {
		return raw
	}
	if plain, err := protocol.DecryptText(raw, key, iv); err == nil && plain != "" {
		if _, aerr := strconv.Atoi(plain); aerr == nil {
			return plain
		}
		return plain
	}
	return "0"
}

// Handshake builds the exact cleartext sent by mobile app.csLogin before
// AES-CBC and hex transport encoding.
func Handshake(username, password, pcid, pcname, version string) string {
	return "@pc|@imcc|" + pcid + "|" + protocol.PasswordToken(password) + "|" +
		username + "|" + pcname + "|" + version + "|!"
}

// Login runs the mobile login flow. pcid may be empty, a numeric identifier,
// or the encrypted identifier previously returned by MyPCID.
func (c *Client) Login(username, password, pcid, pcname string) int64 {
	pcid = NormalizePCID(pcid, c.cfg.Key, c.cfg.IV)

	c.closeConn(false)
	c.mu.Lock()
	previous := c.state
	c.state = State{PCID: pcid}
	// A control-channel re-login must not erase an already active data plane.
	// The UDP P2P socket has its own lifetime and can outlive the TCP session.
	if c.tun != nil && previous.TunnelActive {
		c.state.TunnelActive = previous.TunnelActive
		c.state.TunnelServerIP = previous.TunnelServerIP
		c.state.TunnelClientIP = previous.TunnelClientIP
		c.state.TunnelServerCIDR = previous.TunnelServerCIDR
		c.state.HoleAddr = previous.HoleAddr
		c.state.LocalIP = previous.LocalIP
		c.state.LocalPort = previous.LocalPort
		c.state.XorKey = append([]byte(nil), previous.XorKey...)
	}
	c.username = username
	c.authToken = protocol.PasswordToken(password)
	c.pcname = pcname
	c.logs = append(c.logs[:0], "login requested")
	c.loginGen++
	gen := c.loginGen
	ch := make(chan int64, 1)
	c.loginCh = ch
	c.closedCh = make(chan struct{})
	c.lastTouch = time.Now()
	c.mu.Unlock()

	dialer := net.Dialer{Timeout: c.cfg.DialTimeout}
	conn, err := dialer.Dial("tcp", c.cfg.ServerAddr)
	if err != nil {
		c.mu.Lock()
		c.state.LastError = err.Error()
		c.state.LastEvent = "dial-error"
		c.mu.Unlock()
		return ErrConnect
	}
	c.mu.Lock()
	if c.loginGen != gen {
		c.mu.Unlock()
		_ = conn.Close()
		return ErrTransport
	}
	c.conn = conn
	c.reader = bufio.NewReaderSize(conn, 64*1024)
	c.mu.Unlock()

	go c.readLoop(conn, ch, gen)

	handshake := Handshake(username, password, pcid, pcname, c.cfg.Version)
	if err := c.writeEncrypted(handshake); err != nil {
		c.mu.Lock()
		c.state.LastError = err.Error()
		c.state.LastEvent = "handshake-write-error"
		c.mu.Unlock()
		c.closeConn(false)
		return ErrTransport
	}

	timer := time.NewTimer(c.cfg.LoginTimeout)
	defer timer.Stop()
	select {
	case code := <-ch:
		return code
	case <-timer.C:
		c.closeConn(false)
		return ErrLoginTimeout
	}
}

func (c *Client) writeEncrypted(plain string) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New("core: not connected")
	}
	frame, err := protocol.EncodeEncryptedFrame([]byte(plain), c.cfg.Key, c.cfg.IV)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write(frame)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		return err
	}
	return nil
}

func (c *Client) readLoop(conn net.Conn, loginCh chan int64, gen uint64) {
	br := bufio.NewReaderSize(conn, 64*1024)
	c.mu.Lock()
	if c.conn == conn {
		c.reader = br
	}
	c.mu.Unlock()
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			c.handleFrame(line, loginCh, gen)
		}
		if err != nil {
			c.signalLogin(loginCh, ErrTransport)
			c.mu.Lock()
			if c.loginGen == gen && c.conn == conn {
				c.conn = nil
				c.reader = nil
				if c.state.LoggedIn {
					c.state.LastEvent = "connection-lost"
					c.state.LastError = err.Error()
					c.state.LoggedIn = false
				}
			}
			c.mu.Unlock()
			return
		}
	}
}

func (c *Client) handleFrame(frame []byte, loginCh chan int64, gen uint64) {
	plain, err := protocol.DecodeEncryptedFrame(frame, c.cfg.Key, c.cfg.IV)
	if err != nil {
		c.mu.Lock()
		c.state.LastError = err.Error()
		c.state.LastEvent = "decode-error"
		c.mu.Unlock()
		return
	}
	msg, err := protocol.ParseMessage(plain)
	if err != nil {
		c.mu.Lock()
		c.state.LastError = err.Error()
		c.state.LastEvent = "envelope-error"
		c.mu.Unlock()
		return
	}
	c.handleMessage(msg, loginCh, gen)
}

func (c *Client) signalLogin(ch chan int64, code int64) {
	select {
	case ch <- code:
	default:
	}
}

func (c *Client) handleMessage(m *protocol.ParsedMessage, loginCh chan int64, gen uint64) {
	c.mu.Lock()
	if c.loginGen != gen {
		c.mu.Unlock()
		return
	}
	c.state.LastEvent = m.Cmd
	c.logs = appendLimited(c.logs, "recv "+m.Cmd)
	// Control frames are also consumed by the tunnel state machine. The
	// channel is bounded and only the newest tunnel events are important.
	select {
	case c.events <- m.Raw:
	default:
	}

	if !c.state.LoggedIn {
		switch m.Cmd {
		case "@csok":
			cs, err := protocol.ParseCSOK(m.Fields)
			if err != nil {
				c.state.LastError = err.Error()
				c.mu.Unlock()
				c.signalLogin(loginCh, -5)
				return
			}
			if cs.AssignedPCID != "" {
				c.state.PCID = cs.AssignedPCID
			}
			c.state.Session = cs.Session
			c.state.Identity = cs.Identity
			c.state.LatestVersion = cs.LatestVersion
			c.state.ExtraToken = cs.ExtraToken
			c.state.ProbeHosts = append(c.state.ProbeHosts[:0], cs.ProbeHosts...)
			c.state.Peers = c.state.Peers[:0]
			for _, p := range cs.Peers {
				c.state.Peers = append(c.state.Peers, Peer(p))
			}
			c.state.LoggedIn = true
			c.state.LastError = ""
			c.mu.Unlock()
			c.signalLogin(loginCh, LoginOK)
			return
		case "@pwderr":
			c.state.LastError = "invalid username or password"
			c.mu.Unlock()
			c.signalLogin(loginCh, ErrBadCredentials)
			return
		case "@notime":
			c.state.LastError = "service expired"
			c.mu.Unlock()
			c.signalLogin(loginCh, ErrExpired)
			return
		case "@sqlerr":
			c.state.LastError = "server database error"
			c.mu.Unlock()
			c.signalLogin(loginCh, ErrServer)
			return
		case "@logined":
			c.state.LastError = "account already logged in"
			c.mu.Unlock()
			c.signalLogin(loginCh, ErrAlreadyLoggedIn)
			return
		case "@version":
			c.state.LastError = "client update required"
			c.mu.Unlock()
			c.signalLogin(loginCh, ErrForceUpdate)
			return
		default:
			// Notices/info frames may precede @csok. Keep reading.
			c.mu.Unlock()
			return
		}
	}

	var reply string
	switch m.Cmd {
	case "@pcon":
		if len(m.Fields) >= 3 {
			c.upsertPeerLocked(m.Fields[1], m.Fields[2])
		}
	case "@pcoff":
		if len(m.Fields) >= 2 {
			c.removePeerLocked(m.Fields[1])
		}
	case "@notime", "@version", "@pwderr", "@sqlerr", "@off", "@vipend":
		c.state.LastError = loginErrorText(m.Cmd)
		if m.Cmd == "@notime" || m.Cmd == "@version" || m.Cmd == "@sqlerr" || m.Cmd == "@off" {
			c.state.LoggedIn = false
		}
	case "@pcinfo":
		if c.pendingPCInfo != nil {
			deliver := m.Raw
			select {
			case c.pendingPCInfo <- deliver:
			default:
			}
		} else if len(m.Fields) == 1 {
			// Server asks this endpoint to publish its own info.
			reply = c.pcInfoCommandLocked()
		}
	case "@csout", "@info":
		if c.pendingPCInfo != nil {
			select {
			case c.pendingPCInfo <- m.Raw:
			default:
			}
		}
	case "@nopen", "@nouser", "@csbusy", "@client", "@conpwd", "@cserr", "@ccerr":
		c.state.LastError = loginErrorText(m.Cmd)
	case "@umax":
		c.state.LastError = "target host reached its connection limit"
	}
	c.mu.Unlock()

	if reply != "" {
		_ = c.writeEncrypted(reply)
	}
}

func (c *Client) upsertPeerLocked(id, name string) {
	for i := range c.state.Peers {
		if c.state.Peers[i].ID == id {
			c.state.Peers[i].Name = name
			return
		}
	}
	c.state.Peers = append(c.state.Peers, Peer{ID: id, Name: name})
}

func (c *Client) removePeerLocked(id string) {
	for i := range c.state.Peers {
		if c.state.Peers[i].ID == id {
			c.state.Peers = append(c.state.Peers[:i], c.state.Peers[i+1:]...)
			return
		}
	}
}

func (c *Client) pcInfoCommandLocked() string {
	return "@pc|@info|" + c.state.PCID + "|" + c.state.Identity + "|" + c.pcname + "|!"
}

func loginErrorText(cmd string) string {
	switch cmd {
	case "@pwderr":
		return "invalid username or password"
	case "@notime", "@vipend":
		return "service expired"
	case "@sqlerr":
		return "server database error"
	case "@logined":
		return "account already logged in"
	case "@version":
		return "client update required"
	case "@nopen":
		return "target host has not enabled the service"
	case "@nouser":
		return "target user does not exist"
	case "@csbusy":
		return "local endpoint is busy"
	case "@client":
		return "target is in client mode and already connected"
	case "@conpwd":
		return "connection password is incorrect"
	case "@cserr", "@ccerr":
		return "peer negotiation failed"
	default:
		return cmd
	}
}

func appendLimited(logs []string, line string) []string {
	const max = 200
	if len(logs) >= max {
		copy(logs, logs[len(logs)-max+1:])
		logs = logs[:max-1]
	}
	return append(logs, line)
}

// Snapshot returns a copy of the current state.
func (c *Client) Snapshot() State {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s := c.state
	s.Peers = append([]Peer(nil), c.state.Peers...)
	s.ProbeHosts = append([]string(nil), c.state.ProbeHosts...)
	s.XorKey = append([]byte(nil), c.state.XorKey...)
	return s
}

// MyPCID mirrors main.proxyapp__GetMyPCID: it returns
// AES-EncryptHex(pcid) + "|" + latestVersion. The first component can be fed
// back as the pcid argument to Login without storing plaintext at rest.
func (c *Client) MyPCID() string {
	c.mu.RLock()
	pcid, version := c.state.PCID, c.state.LatestVersion
	c.mu.RUnlock()
	enc, err := protocol.EncryptText([]byte(pcid), c.cfg.Key, c.cfg.IV)
	if err != nil {
		return pcid + "|" + version
	}
	return enc + "|" + version
}

// PCID returns the assigned plaintext identifier. This is an addition for
// native callers; the wire-compatible facade exposes MyPCID instead.
func (c *Client) PCID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.PCID
}

// Version returns the configured protocol version.
func (c *Client) Version() string { return netcfg.Version }

// Info returns a bounded in-memory connection log. Unlike the Android facade
// this never exposes passwords or the derived password token.
func (c *Client) Info() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return strings.Join(c.logs, "\n")
}

// Notice returns an empty string: notices are rendered by the native iOS UI in
// this port rather than by the original Windows WebView.
func (c *Client) Notice() string { return "" }

// AdURL returns an empty string: advertising is not part of the core port.
func (c *Client) AdURL() string { return "" }

// PClist returns "session-id|display-name|..." in server snapshot order. This
// is the pair format consumed by the Android MainActivity's pClist loop.
func (c *Client) PClist() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.state.LoggedIn {
		return ""
	}
	return peersAsPairs(c.state.Peers)
}

// DYNCPCList returns the current dynamic peer list. Native clients call this
// while a tunnel is active; with only the control plane it is a snapshot.
func (c *Client) DYNCPCList() string { return c.PClist() }

func peersAsPairs(peers []Peer) string {
	var b strings.Builder
	for i, p := range peers {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(p.ID)
		b.WriteByte('|')
		b.WriteString(p.Name)
	}
	return b.String()
}

// PCInfo requests details for an online peer. It reproduces the observable
// contract of app.PCInfo: locate the peer, send @pc|@pcinfo|<id>|!, wait up to
// three seconds, and return "csout" if the peer is absent or does not reply.
// The exact payload of a successful reply is server-version dependent and is
// returned without the @...! envelope.
func (c *Client) PCInfo(idOrName string) string {
	c.mu.Lock()
	if !c.state.LoggedIn {
		c.mu.Unlock()
		return "csout"
	}
	var peer *Peer
	for i := range c.state.Peers {
		p := &c.state.Peers[i]
		if p.ID == idOrName || p.Name == idOrName {
			cp := *p
			peer = &cp
			break
		}
	}
	if peer == nil {
		c.mu.Unlock()
		return "csout"
	}
	ch := make(chan string, 1)
	c.pendingPCInfo = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.pendingPCInfo == ch {
			c.pendingPCInfo = nil
		}
		c.mu.Unlock()
	}()
	if err := c.writeEncrypted("@pc|@pcinfo|" + peer.ID + "|!"); err != nil {
		return "csout"
	}
	timer := time.NewTimer(c.cfg.PCInfoTimeout)
	defer timer.Stop()
	select {
	case s := <-ch:
		return s
	case <-timer.C:
		return "csout"
	}
}

// GetServerCIDR returns the peer-network route assigned during tunnel setup.
func (c *Client) GetServerCIDR() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.TunnelServerCIDR
}

// SetLanIP records the local LAN address used by the original LAN traversal
// path. It has no effect until a data-plane transport is negotiated.
func (c *Client) SetLanIP(ip string) {
	c.mu.Lock()
	c.state.LocalIP = ip
	c.mu.Unlock()
}

// GetXorKey returns the per-session UDP payload mask. Nil until a tunnel has
// been established.
func (c *Client) GetXorKey() []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]byte(nil), c.state.XorKey...)
}

// GetVpnServerIP returns the UDP relay reached after Penetrate.
func (c *Client) GetVpnServerIP() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.TunnelServerIP
}

// GetVpnClientIP returns the virtual address assigned to this device.
func (c *Client) GetVpnClientIP() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.TunnelClientIP
}

// GetHoleAddr returns the peer's public hole-punch endpoint, when available.
func (c *Client) GetHoleAddr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.HoleAddr
}

// GetLocalIP returns the bind address selected by tunnel setup.
func (c *Client) GetLocalIP() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.LocalIP
}

// GetLocalPort returns the UDP bind port selected by tunnel setup.
func (c *Client) GetLocalPort() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.LocalPort
}

// Connectioned returns whether a data tunnel is active.
func (c *Client) Connectioned() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.TunnelActive
}

// Touch refreshes the session liveness timestamp. The Android Java layer calls
// this while its activity is alive; our TCP reader keeps the transport alive.
func (c *Client) Touch() {
	c.mu.Lock()
	c.lastTouch = time.Now()
	c.mu.Unlock()
}

// CloseHole tears down local tunnel state. Control-plane-only builds have no
// active hole, so this clears any injected state and is idempotent.
func (c *Client) CloseHole() {
	c.StopRelay()
	c.mu.Lock()
	tun := c.tun
	c.tun = nil
	c.state.TunnelActive = false
	c.state.TunnelServerIP = ""
	c.state.TunnelClientIP = ""
	c.state.TunnelServerCIDR = ""
	c.state.HoleAddr = ""
	c.state.XorKey = nil
	c.mu.Unlock()
	if tun != nil {
		tun.close(true)
	}
}

// LogOut reproduces app.LogOut: write @pc|@bye|<pcid>|! encrypted, then close
// the control socket and clear session state.
func (c *Client) LogOut() {
	c.mu.RLock()
	loggedIn, pcid := c.state.LoggedIn, c.state.PCID
	c.mu.RUnlock()
	if loggedIn {
		_ = c.writeEncrypted("@pc|@bye|" + pcid + "|!")
	}
	c.CloseHole()
	c.closeConn(true)
}

// TCPClose closes the control socket without sending @bye.
func (c *Client) TCPClose() { c.closeConn(false) }

// Penetrate negotiates a tunnel to the selected PC.
func (c *Client) Penetrate(code, password string, _ bool) int64 {
	return c.penetrate(code, password)
}

// CsMapping controls the native server-side mapping mode. It is not part of
// the control-plane subset yet.
func (c *Client) CsMapping(enable bool) bool { return false }

func (c *Client) closeConn(clearState bool) {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.reader = nil
	if clearState {
		c.authToken = ""
		c.state.LoggedIn = false
		c.state.Peers = nil
		c.state.Session = ""
		c.state.Identity = ""
		c.state.ExtraToken = ""
		c.state.ProbeHosts = nil
		c.state.LastEvent = "logout"
	}
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}
