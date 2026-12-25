package core

import (
	"net"
	"strconv"
	"testing"
	"time"
)

func TestMobilePortPair(t *testing.T) {
	var endpoints [2]*net.UDPAddr
	bind := func() *net.UDPConn {
		c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	c := bind()
	for i, port := range []int{48011, 39204} {
		srv := bind()
		endpoints[i] = srv.LocalAddr().(*net.UDPAddr)
		go func() {
			srv.SetReadDeadline(time.Now().Add(time.Second))
			b := make([]byte, 32)
			n, a, e := srv.ReadFromUDP(b)
			if e != nil || string(b[:n]) != "@ZJOK" {
				return
			}
			srv.WriteToUDP([]byte("70000"), a)
			srv.WriteToUDP([]byte(strconv.Itoa(port)), a)
		}()
	}
	lo, hi := observePorts(c, endpoints)
	if lo != 39204 || hi != 48011 {
		t.Fatalf("got %d/%d", lo, hi)
	}
}
func TestMobileSecondStage(t *testing.T) {
	if mobileStage2("123", "192.0.2.4") != "@con|n1x|s2|123|192.0.2.4|！" {
		t.Fatal("wrong frame")
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := &tunnelSession{c: New(nil), cellular: true, mainConn: c, mainPort: c.LocalAddr().(*net.UDPAddr).Port, cancel: make(chan struct{}), dg: make(chan udpDatagram, 1)}
	defer s.close(false)
	s.onControl("@n1x|s1|127.0.0.1|47041|0|!")
	if s.nextStage == nil || s.mobileBase < 30000 || s.mobileBase >= 35000 {
		t.Fatal("missing mobile phase")
	}
}

func TestMobileRetryBlocks(t *testing.T) {
	c := New(nil)
	a, b := c.nextMobileBlock(), c.nextMobileBlock()
	if a < 30000 || b != a+101 || b+100 > 34999 {
		t.Fatalf("invalid blocks %d %d", a, b)
	}
	for i := 0; i < 100; i++ {
		if p := c.nextMobileBlock(); p < 30000 || p+100 > 34999 {
			t.Fatal(p)
		}
	}
}
