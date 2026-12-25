// Package netcfg holds project-level protocol configuration. Deployments can
// override Config fields (server, AES key/IV, version) without touching the
// transport implementation.
package netcfg

const (
	Version    = "1.06"
	ServerAddr = "101.43.214.174:58717"
	AESKey     = "ChengFengPoLang!"
	AESIV      = "17704510080"
	ControlPrefix = "496e31f9031be68e21842e468e7085c6"
)
