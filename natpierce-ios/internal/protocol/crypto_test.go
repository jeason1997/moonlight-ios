package protocol

import (
	"bytes"
	"testing"
)

func TestPasswordToken(t *testing.T) {
	// Independent vector: Python hashlib md5(md5("test-password").hexdigest()).
	const want = "236442808fcd83d3a2b844b4daec845d"
	if got := PasswordToken("test-password"); got != want {
		t.Fatalf("PasswordToken() = %q, want %q", got, want)
	}
}

func TestKnownAnswerFromIndependentPyCryptodome(t *testing.T) {
	// Generated with pycryptodome AES-CBC and PKCS#7 using the recovered
	// key/IV. IV is zero-extended to 16 bytes.
	key := []byte("ChengFengPoLang!")
	iv := []byte("17704510080")
	const want = "36ed83c654de7baa6f49b19666c21112"
	got, err := EncryptHex([]byte("hello"), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("EncryptHex(hello) = %s, want %s", got, want)
	}
	back, err := DecryptHex(got, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if string(back) != "hello" {
		t.Fatalf("roundtrip = %q", back)
	}
}

func TestKnownHandshakeFrame(t *testing.T) {
	key := []byte("ChengFengPoLang!")
	iv := []byte("17704510080")
	plain := HandshakeForTest("alice", "test-password", "0", "alice-iphone")
	const want = "8cb63b6f0057ff79a7da308c5667aa6abeaf0886bc3d8e6a54bbaf98cc7f737dc95313cb4d42ab0c4e4fc9ea9f696266ed43b91b86ac51aeac839ce3066a946ccd63b40a9c2fd36067523e7c7aa02044"
	got, err := EncryptHex([]byte(plain), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("handshake ciphertext mismatch\n got %s\nwant %s", got, want)
	}
}

// HandshakeForTest duplicates the wire layout without importing package core
// (which would create an import cycle in the other direction).
func HandshakeForTest(username, password, pcid, pcname string) string {
	return "@pc|@imcc|" + pcid + "|" + PasswordToken(password) + "|" + username + "|" + pcname + "|1.06|!"
}

func TestEnvelopeAndCSOK(t *testing.T) {
	plain := []byte("@csok|12345678|s1|id-1|1.07|10000001;desktop;10000002;nas|10.0.0.1;10.0.0.2;10.0.0.3|tok!")
	msg, err := ParseMessage(plain)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Cmd != "@csok" {
		t.Fatalf("cmd = %q", msg.Cmd)
	}
	cs, err := ParseCSOK(msg.Fields)
	if err != nil {
		t.Fatal(err)
	}
	if cs.AssignedPCID != "12345678" || cs.Session != "s1" || cs.Identity != "id-1" || cs.LatestVersion != "1.07" || cs.ExtraToken != "tok" {
		t.Fatalf("unexpected CSOK: %+v", cs)
	}
	if len(cs.Peers) != 2 || cs.Peers[0] != (Peer{ID: "10000001", Name: "desktop"}) || cs.Peers[1] != (Peer{ID: "10000002", Name: "nas"}) {
		t.Fatalf("unexpected peers: %+v", cs.Peers)
	}
	if len(cs.ProbeHosts) != 3 || cs.ProbeHosts[2] != "10.0.0.3" {
		t.Fatalf("unexpected probes: %+v", cs.ProbeHosts)
	}
	if _, err := ParseMessage([]byte("@csok|no-terminator")); err == nil {
		t.Fatal("ParseMessage accepted a message without !")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	key := []byte("ChengFengPoLang!")
	iv := []byte("17704510080")
	frame, err := EncodeEncryptedFrame([]byte("@pcon|1|pc!"), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(frame, []byte(" \r\n")) {
		t.Fatalf("outbound frame suffix = %q", frame[len(frame)-3:])
	}
	plain, err := DecodeEncryptedFrame(frame, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "@pcon|1|pc!" {
		t.Fatalf("decoded = %q", plain)
	}
}
