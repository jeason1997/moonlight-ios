package core

import (
	"bufio"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"natpierce.local/core/internal/protocol"
)

// TestNat1xHolePunchAndDataPlane is an off-device protocol integration test.
// It simulates the cloud's normalized @n1x s1 delivery and a peer that answers
// only after seeing a supported UDP hole-punch probe. It then verifies the
// 0/1/2/ok rendezvous, XOR heartbeat, and an ICMP echo round trip through the
// raw-IP data plane.
func TestNat1xHolePunchAndDataPlane(t *testing.T) {
	t.Run("manual", func(t *testing.T) { testNat1xRoute(t, "90000101", false) })
	t.Run("directory", func(t *testing.T) { testNat1xRoute(t, "900001", true) })
}

func testNat1xRoute(t *testing.T, target string, directory bool) {
	// Mock UDP peer for nat1x and the subsequent data channel.
	// Use a fixed high loopback port outside the Windows ephemeral range. A
	// wildcard client socket can otherwise pick the same numeric port as a
	// loopback-only test peer on the same machine, which is impossible against
	// a real remote peer.
	var peer *net.UDPConn
	var err error
	for p := 47000; p < 47050; p++ {
		peer, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peerPort := peer.LocalAddr().(*net.UDPAddr).Port
	const peerUID = "900001"
	key := append([]byte(mobileXorSalt), []byte(peerUID)...)
	const clientVIP, serverVIP = "10.6.22.77", "10.6.22.1"

	udpDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		var client *net.UDPAddr
		gotProbe := false
		firstPort := 0
		for {
			_ = peer.SetReadDeadline(time.Now().Add(8 * time.Second))
			n, from, err := peer.ReadFromUDP(buf)
			if err != nil {
				udpDone <- err
				return
			}
			// Simulate a carrier that drops the initial mapping. Only the second
			// socket may complete the handshake and carry the ICMP exchange.
			if firstPort == 0 {
				firstPort = from.Port
			}
			if from.Port == firstPort || (client != nil && !sameAddr(client, from)) {
				continue
			}
			client = from
			data := append([]byte(nil), buf[:n]...)
			if !gotProbe && string(data) == "0" {
				gotProbe = true
				_, _ = peer.WriteToUDP([]byte(peerUID), client)
				continue
			}
			if gotProbe && string(data) == "0" {
				_, _ = peer.WriteToUDP([]byte("1"), client)
				continue
			}
			if gotProbe && string(data) == "1" {
				_, _ = peer.WriteToUDP([]byte("2"+clientVIP+"|"+serverVIP+"|10.6.22.0/24"), client)
				continue
			}
			if gotProbe && string(data) == "2" {
				_, _ = peer.WriteToUDP([]byte("ok"), client)
				continue
			}
			if gotProbe {
				plain := xorBytes(data, key)
				// Data plane is active once a decrypted packet begins 0x45.
				if len(plain) >= 20 && plain[0] == 0x45 {
					if len(plain) == 20 && plain[1] == 0x01 {
						continue // connect heartbeat
					}
					if len(plain) >= 28 && plain[9] == 1 && plain[20] == 8 {
						// Turn the echo request into an IPv4/ICMP echo reply.
						reply := append([]byte(nil), plain...)
						copy(reply[12:16], []byte{10, 6, 22, 1})
						copy(reply[16:20], []byte{10, 6, 22, 77})
						reply[20] = 0
						reply[22], reply[23] = 0, 0
						binary.BigEndian.PutUint16(reply[22:24], ipChecksum(reply[20:]))
						binary.BigEndian.PutUint16(reply[10:12], 0)
						binary.BigEndian.PutUint16(reply[10:12], ipChecksum(reply[:20]))
						_, _ = peer.WriteToUDP(xorBytes(reply, key), client)
						udpDone <- nil
						return
					}
				}
			}
		}
	}()

	// Mock cloud control plane. It validates the mobile request shape then
	// emits the commands a real server would send for peer NAT type 2.
	ctrl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	ctrlDone := make(chan error, 1)
	go func() {
		conn, err := ctrl.Accept()
		if err != nil {
			ctrlDone <- err
			return
		}
		defer conn.Close()
		keyAES := []byte("ChengFengPoLang!")
		iv := append([]byte("17704510080"), 0, 0, 0, 0, 0)
		send := func(s string) error {
			h, err := protocol.EncryptHex([]byte(s), keyAES, iv)
			if err != nil {
				return err
			}
			_, err = conn.Write([]byte(h + "\r\n"))
			return err
		}
		br := bufio.NewReader(conn)
		// Handshake then @csok with the real seven trailing fields expected by
		// ParseCSOK. Use a synthetic directory entry.
		if _, err := br.ReadString('\n'); err != nil {
			ctrlDone <- err
			return
		}
		if err := send("@csok|12345678|900002|identity|1.03|900001;mock-pc;|1.1.1.1;2.2.2.2;3.3.3.3|token|!"); err != nil {
			ctrlDone <- err
			return
		}
		line, err := br.ReadString('\n')
		if err != nil {
			ctrlDone <- err
			return
		}
		plain, err := protocol.DecryptHex(strings.TrimSpace(line), keyAES, iv)
		if err != nil {
			ctrlDone <- err
			return
		}
		command, token := "@zjOK", ""
		if directory {
			if string(plain) != "@pc|@pcinfo|900001|!" {
				ctrlDone <- &testError{"missing directory lookup"}
				return
			}
			_ = send("@info|900001|identity|mock-pc||!")
			line, err = br.ReadString('\n')
			if err != nil {
				ctrlDone <- err
				return
			}
			plain, err = protocol.DecryptHex(strings.TrimSpace(line), keyAES, iv)
			if err != nil {
				ctrlDone <- err
				return
			}
			command, token = "@zjok", protocol.PasswordToken("test-pass")
		}
		fields := strings.Split(strings.TrimSuffix(string(plain), "|!"), "|")
		if len(fields) < 11 || fields[1] != command || fields[5] != target || fields[9] != token {
			ctrlDone <- &testError{"unexpected mobile request"}
			return
		}
		if !directory {
			_ = send("@cspcid|900001|1|!")
		}
		time.Sleep(30 * time.Millisecond)
		_ = send("@n1x|s1|127.0.0.1|" + itoa(peerPort) + "|!")
		// Wait for logout/bye from test cleanup.
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				ctrlDone <- nil
				return
			}
			p, err := protocol.DecryptHex(strings.TrimSpace(line), keyAES, iv)
			if err == nil && strings.HasPrefix(string(p), "@con|@holeres|y|") {
				// Connection success notification observed.
			}
			if err == nil && strings.HasPrefix(string(p), "@pc|@bye|") {
				ctrlDone <- nil
				return
			}
		}
	}()

	cfg := DefaultConfig()
	cfg.ServerAddr = ctrl.Addr().String()
	cfg.LoginTimeout = 3 * time.Second
	c := New(&cfg)
	defer c.TCPClose()
	if rc := c.Login("test-user", "test-pass", "", "ios-unit-test"); rc < 0 {
		t.Fatalf("login=%d", rc)
	}
	if rc := c.Penetrate(target, "", directory); rc != 1 {
		t.Fatalf("Penetrate=%d, log:\n%s", rc, c.Info())
	}
	s := c.Snapshot()
	if s.LocalPort == int64(c.tun.mainPort) || s.LocalPort != int64(c.tun.conn.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatal("did not retain winning socket")
	}
	if !s.TunnelActive || s.TunnelClientIP != clientVIP || s.TunnelServerIP != serverVIP || s.TunnelServerCIDR != "10.6.22.0/24" {
		t.Fatalf("unexpected tunnel state: %+v", s)
	}
	if len(s.XorKey) != len(key) {
		t.Fatalf("XOR key length=%d", len(s.XorKey))
	}
	result := c.TunnelSelfTest(3000)
	if !strings.HasPrefix(result, "ok: ICMP echo reply") {
		t.Fatalf("self-test failed: %s\nlog:\n%s", result, c.Info())
	}
	c.LogOut()
	select {
	case err := <-udpDone:
		if err != nil {
			t.Fatalf("UDP peer: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("UDP peer did not observe data-plane echo")
	}
	select {
	case err := <-ctrlDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("control plane mock did not observe logout")
	}
}

type testError struct{ s string }

func (e *testError) Error() string { return e.s }

func itoa(n int) string {
	// Small local helper avoids exporting test-only formatting logic.
	if n == 0 {
		return "0"
	}
	var a [20]byte
	i := len(a)
	for n > 0 {
		i--
		a[i] = byte('0' + n%10)
		n /= 10
	}
	return string(a[i:])
}

func TestN11EndpointAndBusy(t *testing.T) {
	for _, offer := range []string{"@n11|s1|127.0.0.1|47033|!", "@n11|127.0.0.1|47033|!"} {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		session := &tunnelSession{c: New(nil), mainConn: conn}
		session.onControl(offer)
		conn.Close()
		if !session.natActive || session.natPort != 47033 || session.natAttempts != 1 {
			t.Fatalf("bad offer %s", offer)
		}
		if done, rc := session.onControl("@csbusy|!"); !done || rc != -5 {
			t.Fatal("busy reply ignored")
		}
	}
}

func TestRouteIPv4(t *testing.T) {
	if ip := routeIPv4(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 58717}); !ip.IsLoopback() {
		t.Fatalf("wrong route %v", ip)
	}
	if routeIPv4(nil) != nil || routeIPv4(&net.TCPAddr{IP: net.IPv6loopback, Port: 1}) != nil {
		t.Fatal("accepted invalid IPv4 destination")
	}
}

type routeTestConn struct {
	net.Conn
	local net.IP
}

func (c routeTestConn) LocalAddr() net.Addr { return &net.TCPAddr{IP: c.local, Port: 41000} }
func (c routeTestConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 58717}
}
func TestRouteChangeDetection(t *testing.T) {
	c := New(nil)
	if c.RouteChanged() {
		t.Fatal("no control connection")
	}
	c.conn = routeTestConn{local: net.IPv4(127, 0, 0, 1)}
	if c.RouteChanged() {
		t.Fatal("stable route triggered reconnect")
	}
	c.conn = routeTestConn{local: net.IPv4(192, 0, 2, 5)}
	if !c.RouteChanged() {
		t.Fatal("stale control connection not detected")
	}
}

func TestDirectoryAndManualRendezvous(t *testing.T) {
	session := tunnelSession{userID: "uid", authToken: "account", code: "1234567"}
	if got := session.rendezvousRequest(11, 12, "0", "lan"); got != "@con|@zjok|uid||2|1234567|11|12|0|account|lan|!" {
		t.Fatal("incorrect directory request")
	}
	session.code = "12345678"
	if got := session.rendezvousRequest(11, 12, "0", "lan"); got != "@con|@zjOK|uid||2|12345678|11|12|0||lan|!" {
		t.Fatal("incorrect manual request")
	}
}
