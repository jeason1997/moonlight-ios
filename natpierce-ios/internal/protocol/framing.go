package protocol

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// CmdSeparator is the local web-console separator (4 ASCII bytes).
	CmdSeparator = "<$!$>"
	// FieldSeparator separates fields inside encrypted remote messages.
	FieldSeparator = "|"
	// OutboundSuffix is appended by TCPTools.TCPSend after the ciphertext hex.
	// It is bytes 20 0d 0a at natpierce.dll 0x6c5d3028.
	OutboundSuffix = " \r\n"
)

// EncodeEncryptedFrame returns the exact bytes written by TCPTools.TCPSend.
func EncodeEncryptedFrame(plain []byte, key, iv []byte) ([]byte, error) {
	cipherHex, err := EncryptHex(plain, key, iv)
	if err != nil {
		return nil, err
	}
	return []byte(cipherHex + OutboundSuffix), nil
}

// DecodeEncryptedFrame decrypts one newline-delimited server frame.
// socket.TCPRecv strips CRLF, AES-decrypts the remaining text and TrimSpaces
// the plaintext. It does not use the trailing space that clients send.
func DecodeEncryptedFrame(frame []byte, key, iv []byte) ([]byte, error) {
	text := strings.TrimSpace(string(frame))
	if text == "" {
		return nil, errors.New("protocol: empty frame")
	}
	plain, err := DecryptHex(text, key, iv)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimSpace(string(plain))), nil
}

// ParsedMessage is one decrypted remote message.
type ParsedMessage struct {
	Raw    string   // decrypted text without the final '!'
	Fields []string // strings.Split(Raw, "|")
	Cmd    string   // Fields[0], e.g. "@csok"
}

// ParseMessage validates the '@' ... '!' envelope observed in socket.TCPRecv.
func ParseMessage(plain []byte) (*ParsedMessage, error) {
	s := strings.TrimSpace(string(plain))
	if len(s) < 2 || s[0] != '@' || s[len(s)-1] != '!' {
		return nil, fmt.Errorf("protocol: message lacks @...! envelope: %q", s)
	}
	body := s[:len(s)-1]
	fields := strings.Split(body, FieldSeparator)
	if len(fields) == 0 || fields[0] == "" {
		return nil, errors.New("protocol: message has no command")
	}
	return &ParsedMessage{Raw: body, Fields: fields, Cmd: fields[0]}, nil
}

// FormatMessage joins fields with '|' and appends the protocol terminator.
func FormatMessage(fields ...string) string {
	return strings.Join(fields, FieldSeparator) + "!"
}

// CSOK is the parsed @csok server welcome. Field meanings are inferred from
// socket.TCPRecv at 0x6c4bfd70..0x6c4c0cc8. Unknown trailing fields are kept.
//
// Observed layout (zero-based after the command):
//
//	0  assigned PCID          -> state.pcid
//	1  session/tunnel key     -> state.session
//	2  identity/token         -> state.identity
//	3  latest/min client ver  -> state.latestVersion
//	4  "key;name;key;name..." -> online host snapshot
//	5  "probe1;probe2;probe3" -> UDP probe endpoints
//	6  extra session token    -> state.extraToken
//
// Full wire form: @csok|<0>|<1>|<2>|<3>|<4>|<5>|<6>!
type CSOK struct {
	AssignedPCID  string
	Session       string
	Identity      string
	LatestVersion string
	Peers         []Peer
	ProbeHosts    []string
	ExtraToken    string
	RawFields     []string
}

// Peer is one entry in the online host snapshot.
type Peer struct {
	ID   string
	Name string
}

// ParseCSOK parses the @csok fields following the command name.
func ParseCSOK(fields []string) (*CSOK, error) {
	if len(fields) > 0 && fields[0] == "@csok" {
		fields = fields[1:]
	}
	if len(fields) < 7 {
		return nil, fmt.Errorf("protocol: @csok has %d fields, want at least 7", len(fields))
	}
	c := &CSOK{
		AssignedPCID:  fields[0],
		Session:       fields[1],
		Identity:      fields[2],
		LatestVersion: fields[3],
		ExtraToken:    fields[6],
		RawFields:     append([]string(nil), fields...),
	}
	if fields[4] != "" {
		parts := strings.Split(fields[4], ";")
		for i := 0; i+1 < len(parts); i += 2 {
			if parts[i] == "" {
				continue
			}
			c.Peers = append(c.Peers, Peer{ID: parts[i], Name: parts[i+1]})
		}
	}
	if fields[5] != "" {
		c.ProbeHosts = strings.Split(fields[5], ";")
	}
	return c, nil
}
