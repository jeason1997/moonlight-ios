package core

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"natpierce.local/core/internal/protocol"
)

var testKey = []byte("ChengFengPoLang!")
var testIV = []byte("17704510080")

func testConfig(addr string, timeout time.Duration) *Config {
	return &Config{
		ServerAddr:    addr,
		Key:           testKey,
		IV:            testIV,
		Version:       "1.06",
		LoginTimeout:  timeout,
		PCInfoTimeout: 500 * time.Millisecond,
		DialTimeout:   time.Second,
	}
}

func serverFrame(t *testing.T, plain string) []byte {
	t.Helper()
	h, err := protocol.EncryptHex([]byte(plain), testKey, testIV)
	if err != nil {
		t.Fatal(err)
	}
	// socket.TCPRecv strips CRLF and expects ciphertext hex without the
	// client-side trailing space.
	return []byte(h + "\r\n")
}

func readClientPlain(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read client frame: %v", err)
	}
	plain, err := protocol.DecryptHex(strings.TrimSpace(line), testKey, testIV)
	if err != nil {
		t.Fatalf("decrypt client frame %q: %v", line, err)
	}
	return string(plain)
}

func TestLoginControlPlaneRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotHello := make(chan string, 1)
	gotInfo := make(chan string, 1)
	gotBye := make(chan string, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		hello := readClientPlain(t, br)
		gotHello <- hello
		want := Handshake("alice", "test-password", "0", "alice-iphone", "1.06")
		if hello != want {
			serverErr <- fmt.Errorf("handshake mismatch:\n got %q\nwant %q", hello, want)
			return
		}
		conn.Write(serverFrame(t, "@csok|12345678|s1|id-1|1.07|10000001;desktop;10000002;nas|10.0.0.1;10.0.0.2;10.0.0.3|tok!"))
		conn.Write(serverFrame(t, "@pcon|10000003|router!"))
		for {
			msg := readClientPlain(t, br)
			switch {
			case strings.HasPrefix(msg, "@pc|@pcinfo|"):
				gotInfo <- msg
				conn.Write(serverFrame(t, "@pcinfo|desktop|10.0.0.5|22>22;80>8080!"))
			case strings.HasPrefix(msg, "@pc|@bye|"):
				gotBye <- msg
				return
			}
		}
	}()

	c := New(testConfig(ln.Addr().String(), 2*time.Second))
	if code := c.Login("alice", "test-password", "", "alice-iphone"); code != LoginOK {
		t.Fatalf("Login code = %d, want %d", code, LoginOK)
	}
	if got := <-gotHello; got == "" {
		t.Fatal("server did not receive handshake")
	}
	deadline := time.Now().Add(time.Second)
	for {
		s := c.Snapshot()
		if len(s.Peers) == 3 {
			if s.Peers[0].ID != "10000001" || s.Peers[0].Name != "desktop" || s.Peers[2].ID != "10000003" || s.Peers[2].Name != "router" {
				t.Fatalf("unexpected peers: %+v", s.Peers)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer push not applied: %+v", s.Peers)
		}
		time.Sleep(10 * time.Millisecond)
	}
	s := c.Snapshot()
	if !s.LoggedIn || s.PCID != "12345678" || s.Session != "s1" || s.Identity != "id-1" || s.LatestVersion != "1.07" || s.ExtraToken != "tok" {
		t.Fatalf("unexpected session state: %+v", s)
	}
	if got, want := c.PClist(), "10000001|desktop|10000002|nas|10000003|router"; got != want {
		t.Fatalf("PClist = %q, want %q", got, want)
	}
	if got, want := c.DYNCPCList(), c.PClist(); got != want {
		t.Fatalf("DYNCPCList = %q, want %q", got, want)
	}
	mypcid := c.MyPCID()
	parts := strings.Split(mypcid, "|")
	if len(parts) != 2 || parts[1] != "1.07" {
		t.Fatalf("MyPCID = %q", mypcid)
	}
	dec, err := protocol.DecryptText(parts[0], testKey, testIV)
	if err != nil || dec != "12345678" {
		t.Fatalf("MyPCID encrypted component decrypt = %q, %v", dec, err)
	}
	if got := c.PCInfo("10000001"); got != "@pcinfo|desktop|10.0.0.5|22>22;80>8080" {
		t.Fatalf("PCInfo = %q", got)
	}
	if got := <-gotInfo; got != "@pc|@pcinfo|10000001|!" {
		t.Fatalf("server saw pcinfo request %q", got)
	}
	if got := c.Version(); got != "1.06" {
		t.Fatalf("Version = %q", got)
	}
	c.Touch()
	c.LogOut()
	if got := <-gotBye; got != "@pc|@bye|12345678|!" {
		t.Fatalf("logout frame = %q", got)
	}
	if c.Snapshot().LoggedIn || c.PClist() != "" {
		t.Fatal("LogOut did not clear state")
	}
	select {
	case err := <-serverErr:
		t.Fatal(err)
	default:
	}
}

func TestLoginUsesDecryptedPersistedPCID(t *testing.T) {
	enc, err := protocol.EncryptText([]byte("87654321"), testKey, testIV)
	if err != nil {
		t.Fatal(err)
	}
	if got := NormalizePCID(enc, testKey, testIV); got != "87654321" {
		t.Fatalf("NormalizePCID(encrypted) = %q", got)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	seen := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		seen <- readClientPlain(t, bufio.NewReader(conn))
		conn.Write(serverFrame(t, "@pwderr!"))
	}()
	c := New(testConfig(ln.Addr().String(), time.Second))
	if code := c.Login("bob", "pw", enc, "bob-pc"); code != ErrBadCredentials {
		t.Fatalf("Login code = %d, want %d", code, ErrBadCredentials)
	}
	want := Handshake("bob", "pw", "87654321", "bob-pc", "1.06")
	if got := <-seen; got != want {
		t.Fatalf("handshake with encrypted persisted PCID:\n got %q\nwant %q", got, want)
	}
}

func TestLoginErrorFrames(t *testing.T) {
	cases := []struct {
		frame string
		want  int64
	}{
		{"@pwderr!", ErrBadCredentials},
		{"@notime!", ErrExpired},
		{"@sqlerr!", ErrServer},
		{"@logined!", ErrAlreadyLoggedIn},
		{"@version!", ErrForceUpdate},
	}
	for _, tc := range cases {
		t.Run(tc.frame, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				readClientPlain(t, bufio.NewReader(conn))
				conn.Write(serverFrame(t, tc.frame))
				time.Sleep(100 * time.Millisecond)
				conn.Close()
			}()
			c := New(testConfig(ln.Addr().String(), time.Second))
			if code := c.Login("alice", "pw", "0", "pc"); code != tc.want {
				t.Fatalf("Login code = %d, want %d", code, tc.want)
			}
		})
	}
}

func TestLoginTimeoutAndDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		// Read the handshake but never answer.
		readClientPlain(t, bufio.NewReader(conn))
		time.Sleep(time.Second)
		conn.Close()
	}()
	c := New(testConfig(addr, 150*time.Millisecond))
	if code := c.Login("alice", "pw", "0", "pc"); code != ErrLoginTimeout {
		t.Fatalf("Login timeout code = %d, want %d", code, ErrLoginTimeout)
	}
	ln.Close()
	c = New(testConfig(addr, 150*time.Millisecond))
	if code := c.Login("alice", "pw", "0", "pc"); code != ErrConnect {
		t.Fatalf("Login dial code = %d, want %d", code, ErrConnect)
	}
}

func TestDataPlaneMethodsAreExplicitlyUnavailable(t *testing.T) {
	c := New(nil)
	if got := c.Penetrate("12345678", "", false); got != ErrConnect {
		t.Fatalf("unauthenticated Penetrate = %d, want %d", got, ErrConnect)
	}
	if c.CsMapping(true) || c.Connectioned() {
		t.Fatal("unimplemented data-plane methods must not report success")
	}
	// A copy of a returned key must not mutate internal state.
	k := c.GetXorKey()
	if len(k) != 0 {
		t.Fatalf("unexpected initial xor key: %x", k)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = c.Snapshot()
			c.Touch()
		}
	}()
	wg.Wait()
}
