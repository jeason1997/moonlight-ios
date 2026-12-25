// Package protocol implements the wire-level codec used by NatPierce v1.06.
package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const blockSize = aes.BlockSize

// PasswordToken reproduces socket.Login2: lowercase hex MD5 of the lowercase
// hex MD5 of the UTF-8 password. It is an authentication token, not key
// derivation for the transport cipher.
func PasswordToken(password string) string {
	first := md5.Sum([]byte(password))
	firstHex := hex.EncodeToString(first[:])
	second := md5.Sum([]byte(firstHex))
	return hex.EncodeToString(second[:])
}

// Normalize16 returns the first 16 bytes of in, zero-padded to 16 bytes.
// The protocol copies min(len(in), 16) bytes into a zeroed [16]byte. With the
// built-in constants this leaves five zero bytes after the 11-byte IV.
func Normalize16(in []byte) [blockSize]byte {
	var out [blockSize]byte
	copy(out[:], in)
	return out
}

func pkcs7Pad(in []byte) []byte {
	n := blockSize - len(in)%blockSize
	out := make([]byte, len(in)+n)
	copy(out, in)
	copy(out[len(in):], strings.Repeat(string([]byte{byte(n)}), n))
	return out
}

func pkcs7Unpad(in []byte) ([]byte, error) {
	if len(in) == 0 || len(in)%blockSize != 0 {
		return nil, errors.New("protocol: ciphertext is not a positive multiple of 16 bytes")
	}
	n := int(in[len(in)-1])
	if n < 1 || n > blockSize || n > len(in) {
		return nil, errors.New("protocol: invalid PKCS#7 padding")
	}
	// The original only uses the final padding byte. Checking the full pad is
	// stricter and prevents malformed plaintext from being accepted.
	for _, b := range in[len(in)-n:] {
		if int(b) != n {
			return nil, errors.New("protocol: inconsistent PKCS#7 padding")
		}
	}
	return in[:len(in)-n], nil
}

// EncryptHex encrypts data with AES-128-CBC, PKCS#7 padding and returns
// lowercase hexadecimal. key and iv are truncated or zero-padded to 16 bytes.
func EncryptHex(data, key, iv []byte) (string, error) {
	k := Normalize16(key)
	v := Normalize16(iv)
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return "", fmt.Errorf("protocol: create AES cipher: %w", err)
	}
	padded := pkcs7Pad(data)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, v[:]).CryptBlocks(out, padded)
	return hex.EncodeToString(out), nil
}

// DecryptHex performs the inverse of EncryptHex.
func DecryptHex(text string, key, iv []byte) ([]byte, error) {
	text = strings.TrimSpace(text)
	raw, err := hex.DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("protocol: ciphertext hex: %w", err)
	}
	if len(raw) == 0 || len(raw)%blockSize != 0 {
		return nil, errors.New("protocol: ciphertext must be a non-empty multiple of 16")
	}
	k := Normalize16(key)
	v := Normalize16(iv)
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, fmt.Errorf("protocol: create AES cipher: %w", err)
	}
	plain := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, v[:]).CryptBlocks(plain, raw)
	return pkcs7Unpad(plain)
}

// EncryptText is the string form used to encrypt a persisted PCID.
func EncryptText(plain, key, iv []byte) (string, error) {
	return EncryptHex(plain, key, iv)
}

// DecryptText is the string form used to read an encrypted persisted PCID.
func DecryptText(cipherHex string, key, iv []byte) (string, error) {
	b, err := DecryptHex(cipherHex, key, iv)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
