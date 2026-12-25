// Package app is the gomobile-bindable facade. Its exported functions mirror
// a small portable facade used by both the standalone demo and the Moonlight fork.
// It exposes login, status, tunnel and relay operations to ObjC/Swift.

package app

import (
	"encoding/json"
	"strings"

	"natpierce.local/core/internal/core"
)

var client = core.New(nil)

// Login authenticates against the service. pcid may be empty, numeric, or the
// encrypted value returned by GetMyPCID. It returns a non-negative NAT/session
// code on success, or a negative code from the original error families.
func Login(username, password, pcid, pcname string) int64 {
	return client.Login(username, password, pcid, pcname)
}

// GetMyPCID returns "<AES(pcid)>|<latestVersion>". The encrypted first part is
// accepted by Login again, matching the Android SharedPreferences flow.
func GetMyPCID() string { return client.MyPCID() }

// GetVersion returns the configured protocol version ("1.06").
func GetVersion() string { return client.Version() }

// IsLoggedIn reports the live control session state, used by the app's
// automatic re-authentication supervisor.
func IsLoggedIn() bool { return client.Snapshot().LoggedIn }

// LastError exposes the most recent transport/session diagnostic string.
func LastError() string { return client.Snapshot().LastError }

// GetInfo returns bounded diagnostic connection logs.
func GetInfo() string { return client.Info() }

// GetNotice is retained for source compatibility; the core port has no
// WebView notice feed.
func GetNotice() string { return client.Notice() }

// GetAdUrl is retained for source compatibility and returns "".
func GetAdUrl() string { return client.AdURL() }

// OnlineComputers returns the selectable remote peers in server order.
func OnlineComputers() string {
	data, _ := json.Marshal(computers(client.Snapshot()))
	return string(data)
}

func computers(state core.State) []core.Peer {
	result := make([]core.Peer, 0, len(state.Peers))
	indices := make(map[string]int)
	if !state.LoggedIn {
		return result
	}
	for _, peer := range state.Peers {
		id := peer.ID
		// Online PC IDs are variable-length. The separate 8-digit access
		// code is only used for manual connections. Session is not a PC ID.
		if id == "" || strings.Trim(id, "0123456789") != "" || id == state.PCID {
			continue
		}
		if index, ok := indices[id]; ok {
			result[index] = peer
			continue
		}
		indices[id] = len(result)
		result = append(result, peer)
	}
	return result
}

// PClist returns the online-host snapshot as id|name pairs.
func PClist() string { return client.PClist() }

// DYNCPCList returns the dynamic peer snapshot as id|name pairs.
func DYNCPCList() string { return client.DYNCPCList() }

// PCInfo queries a peer and returns "csout" on timeout/absence.
func PCInfo(idOrName string) string { return client.PCInfo(idOrName) }

// Penetrate is the tunnel-negotiation entry point. This build implements the
// control plane; see README for the data-plane status.
func Penetrate(code, password string, enableVPN bool) int64 {
	return client.Penetrate(code, password, enableVPN)
}

// LogOut sends the encrypted @bye frame and closes the control socket.
func LogOut() { client.LogOut() }

// Touch refreshes local session liveness.
func Touch() { client.Touch() }

// CsMapping is retained for API compatibility with the mobile server-side
// mapping switch. It reports false until that subsystem is ported.
func CsMapping(enable bool) bool { return client.CsMapping(enable) }

// TCPClose closes the control socket without sending @bye.
func TCPClose() { client.TCPClose() }

// CloseHole clears any local tunnel state.
func CloseHole() { client.CloseHole() }

// SetLanIP records the local LAN address for the future LAN data-plane path.
func SetLanIP(ip string) { client.SetLanIP(ip) }

// Connectioned reports whether a data tunnel is active.
func Connectioned() bool { return client.Connectioned() }

// GetXorKey returns the session UDP mask, or nil when no tunnel is active.
func GetXorKey() []byte { return client.GetXorKey() }

// GetVpnServerIP returns the negotiated UDP relay.
func GetVpnServerIP() string { return client.GetVpnServerIP() }

// GetVpnClientIP returns this device's virtual address.
func GetVpnClientIP() string { return client.GetVpnClientIP() }

// GetServerCIDR returns the route of the peer network.
func GetServerCIDR() string { return client.GetServerCIDR() }

// GetHoleAddr returns the peer's public endpoint.
func GetHoleAddr() string { return client.GetHoleAddr() }

// GetLoclIP returns the local bind address selected by tunnel setup.
func GetLoclIP() string { return client.GetLocalIP() }

// GetLoclPort returns the local UDP bind port selected by tunnel setup.
func GetLoclPort() int64 { return client.GetLocalPort() }

// GetLocalIP is a correctly spelled alias for GetLoclIP.
func GetLocalIP() string { return client.GetLocalIP() }

// GetLocalPort is a correctly spelled alias for GetLoclPort.
func GetLocalPort() int64 { return client.GetLocalPort() }

// TunnelWritePacket sends one raw IPv4 packet through the negotiated XOR/UDP
// data channel. It returns the plaintext byte count or -1 when disconnected.
// A NetworkExtension target can use this pair to bridge NEPacketTunnelFlow.
func TunnelWritePacket(data []byte) int64 { return client.TunnelWritePacket(data) }

// TunnelReadPacket returns the next raw IPv4 packet decrypted from the P2P
// channel, or nil when timeoutMS expires. timeoutMS <= 0 polls immediately.
func TunnelReadPacket(timeoutMS int64) []byte { return client.TunnelReadPacket(timeoutMS) }

// TunnelSelfTest sends an ICMP echo request inside the P2P tunnel and reports
// the peer reply plus byte/packet counters in a human-readable diagnostic.
func TunnelSelfTest(timeoutMS int64) string { return client.TunnelSelfTest(timeoutMS) }

// TunnelStats reports the active endpoint and traffic counters.
func TunnelStats() string { return client.TunnelStats() }

// StartRelay exposes Moonlight's loopback forwarding endpoints while the P2P
// tunnel is active. It does not use or require NetworkExtension.
func StartRelay() bool { return client.StartRelay() }

// StopRelay closes Moonlight's loopback endpoints and reliable stream.
func StopRelay() { client.StopRelay() }

// RelayStats returns frame counters and the last forwarding event.
func RelayStats() string { return client.RelayStats() }

// RelayDiagnostics returns only transport-stage lines suitable for a device
// log. It omits login frames and other account-identifying data.
func RelayDiagnostics() string {
	var out []string
	for _, line := range strings.Split(GetInfo(), "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "tunnel:") || strings.HasPrefix(s, "relay:") {
			out = append(out, s)
		}
	}
	if len(out) > 24 {
		out = out[len(out)-24:]
	}
	return strings.Join(out, " | ")
}

func CheckSunshine() bool { return client.CheckSunshine() }

func RouteChanged() bool { return client.RouteChanged() }
