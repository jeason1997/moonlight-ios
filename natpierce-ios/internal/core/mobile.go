package core

import (
	"net"
	"strconv"
	"strings"
	"time"
)

func cellularIPv4(addr string) bool {
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if !strings.HasPrefix(iface.Name, "pdp_ip") {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ip, _, _ := net.ParseCIDR(a.String())
			if ip != nil && ip.String() == addr {
				return true
			}
		}
	}
	return false
}

// The two endpoints are supplied in the login response. Never use an
// unrelated datagram to populate either observation.
func measureMobilePorts(conn *net.UDPConn, hosts []string) (int, int) {
	if len(hosts) < 2 {
		return 0, 0
	}
	var endpoints [2]*net.UDPAddr
	for i, h := range hosts[:2] {
		ip := net.ParseIP(strings.TrimSpace(h)).To4()
		if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return 0, 0
		}
		endpoints[i] = &net.UDPAddr{IP: ip, Port: 33272}
	}
	return observePorts(conn, endpoints)
}

func observePorts(conn *net.UDPConn, endpoints [2]*net.UDPAddr) (int, int) {
	if sameAddr(endpoints[0], endpoints[1]) {
		return 0, 0
	}
	defer conn.SetReadDeadline(time.Time{})
	var ports [2]int
	var buf [64]byte
	for round := 0; round < 2; round++ {
		for i, dst := range endpoints {
			if ports[i] == 0 {
				_, _ = conn.WriteToUDP([]byte("@ZJOK"), dst)
			}
		}
		_ = conn.SetReadDeadline(time.Now().Add(450 * time.Millisecond))
		for {
			n, from, err := conn.ReadFromUDP(buf[:])
			if err != nil {
				break
			}
			port, err := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
			if err != nil || port <= 0 || port > 65535 {
				continue
			}
			for i, dst := range endpoints {
				if sameAddr(from, dst) {
					ports[i] = port
				}
			}
			if ports[0] != 0 && ports[1] != 0 {
				return min(ports[0], ports[1]), max(ports[0], ports[1])
			}
		}
	}
	return 0, 0
}

func mobileStage2(uid, ip string) string {
	if net.ParseIP(ip).To4() == nil {
		ip = "0"
	}
	// The Android s2 message uses a full-width terminating punctuation mark.
	return "@con|n1x|s2|" + uid + "|" + ip + "|！"
}
