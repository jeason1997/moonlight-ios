package core

import (
	"encoding/binary"
	"github.com/xtaci/smux"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// Opt-in smoke test for the running Windows helper. Uses a local UDP
// socket in place of the phone and TUN. Run only while the phone is idle.
func TestWindowsSunshine(t *testing.T) {
	target := os.Getenv("ML_HELPER_TEST")
	if target == "" {
		t.Skip("set ML_HELPER_TEST to a local virtual adapter IP")
	}
	ip := net.ParseIP(target)
	if ip == nil {
		t.Fatal("invalid IP")
	}
	for round := 0; round < 2; round++ {
		func() {
			conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: ip, Port: relaySourcePort}, &net.UDPAddr{IP: ip, Port: relayHelperPort})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			stop := make(chan struct{})
			defer close(stop)
			k := newKCPConn(uint32(time.Now().UnixNano()), func(body []byte) { conn.Write(relayFrame(relayFrameKCP, body)) })
			defer k.Close()
			k.startTicker(stop)
			go func() {
				buf := make([]byte, 2048)
				for {
					n, e := conn.Read(buf)
					if e != nil {
						return
					}
					if n >= 5 && string(buf[:4]) == relayMagic && buf[4] == relayFrameKCP {
						k.input(buf[5:n])
					}
				}
			}()
			sess, err := smux.Client(k, relayMuxConfig())
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			stream, err := sess.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			stream.SetDeadline(time.Now().Add(6 * time.Second))
			header := binary.BigEndian.AppendUint16(nil, 47989)
			if _, err = stream.Write(append(header, []byte("GET /serverinfo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")...)); err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(stream)
			if !strings.Contains(string(b), "<appversion>") {
				t.Fatalf("round %d: %d bytes, %v", round, len(b), err)
			}
			t.Logf("round %d received %d bytes including Sunshine version", round, len(b))
		}()
	}
}
