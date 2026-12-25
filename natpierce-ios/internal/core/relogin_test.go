package core

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"natpierce.local/core/internal/protocol"
)

// TestControlDropDetectedAndReloginWorks covers the native side of the iOS
// auto-login supervisor: a dropped control TCP must flip LoggedIn to false so
// the UI can reauthenticate, and a fresh Login with the saved credentials must
// restore the session.
func TestControlDropDetectedAndReloginWorks(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		key := []byte("ChengFengPoLang!")
		iv := append([]byte("17704510080"), 0, 0, 0, 0, 0)
		send := func(conn net.Conn, s string) error {
			h, err := protocol.EncryptHex([]byte(s), key, iv)
			if err != nil {
				return err
			}
			_, err = conn.Write([]byte(h + "\r\n"))
			return err
		}
		for session := 0; session < 2; session++ {
			conn, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				conn.Close()
				done <- err
				return
			}
			pcid := "1234567" + string(rune('0'+session))
			if err := send(conn, "@csok|"+pcid+"|900002|identity|1.03|777777;peer;|1.1.1.1;2.2.2.2;3.3.3.3|token|!"); err != nil {
				conn.Close()
				done <- err
				return
			}
			if session == 0 {
				// Simulate server-side credential/session invalidation: drop
				// the authenticated control TCP without a @bye exchange.
				conn.Close()
				continue
			}
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					conn.Close()
					done <- nil
					return
				}
				p, err := protocol.DecryptHex(strings.TrimSpace(line), key, iv)
				if err == nil && strings.HasPrefix(string(p), "@pc|@bye|") {
					conn.Close()
					done <- nil
					return
				}
			}
		}
	}()

	cfg := DefaultConfig()
	cfg.ServerAddr = ln.Addr().String()
	cfg.LoginTimeout = 2 * time.Second
	c := New(&cfg)
	if rc := c.Login("user", "pass", "", "relogin-test"); rc < 0 {
		t.Fatalf("first login=%d", rc)
	}
	deadline := time.Now().Add(time.Second)
	for c.Snapshot().LoggedIn && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if c.Snapshot().LoggedIn {
		t.Fatalf("control drop not reflected in LoggedIn; info=%s", c.Info())
	}
	if got := c.PCInfo("777777"); got != "csout" {
		t.Fatalf("PCInfo while logged out=%q", got)
	}
	if rc := c.Login("user", "pass", "", "relogin-test"); rc < 0 {
		t.Fatalf("second login=%d log=%s", rc, c.Info())
	}
	if !c.Snapshot().LoggedIn {
		t.Fatal("session not restored after re-login")
	}
	c.LogOut()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mock server did not observe logout")
	}
}
