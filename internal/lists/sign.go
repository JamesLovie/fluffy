package lists

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

// A signature proves that an update comes from whoever signed the first copy,
// even if the website that serves it is taken over.
const (
	keyPrefix = "fluffy1-"
	sigHeader = "fluffy-signature 1"
	sigDomain = "fluffy rule list\x00"
)

var enc = base64.RawURLEncoding.Strict()

// NewKey returns a private seed to keep and a public key to publish.
func NewKey() (seed, public string) {
	b := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(b)
	s := enc.EncodeToString(b)
	p, _ := PublicKey(s)
	return s, p
}

func private(seed string) (ed25519.PrivateKey, error) {
	b, err := enc.DecodeString(seed)
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("the stored signing key is damaged")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

func PublicKey(seed string) (string, error) {
	k, err := private(seed)
	if err != nil {
		return "", err
	}
	return keyPrefix + enc.EncodeToString(k.Public().(ed25519.PublicKey)), nil
}

func CheckKey(s string) error {
	_, err := parseKey(s)
	return err
}

func parseKey(s string) (ed25519.PublicKey, error) {
	v, ok := strings.CutPrefix(s, keyPrefix)
	b, err := enc.DecodeString(v)
	if !ok || err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("that is not a publisher key; it should start with " + keyPrefix)
	}
	return b, nil
}

// Sign returns the text of the .sig file that goes beside a list.
func Sign(seed string, list []byte) ([]byte, error) {
	k, err := private(seed)
	if err != nil {
		return nil, err
	}
	pub, _ := PublicKey(seed)
	sig := ed25519.Sign(k, append([]byte(sigDomain), list...))
	return []byte(sigHeader + "\n" + pub + "\n" + enc.EncodeToString(sig) + "\n"), nil
}

// Verify checks a list against its .sig file and returns the key that signed it.
func Verify(sigFile, list []byte) (string, error) {
	f := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(sigFile), "\r", "")), "\n")
	if len(f) != 3 || f[0] != sigHeader {
		return "", errors.New("the signature file is not one Fluffy can read")
	}
	pub, err := parseKey(f[1])
	if err != nil {
		return "", err
	}
	sig, err := enc.DecodeString(f[2])
	if err != nil || !ed25519.Verify(pub, append([]byte(sigDomain), list...), sig) {
		return "", errors.New("the signature does not match the list, so someone may have changed it")
	}
	return f[1], nil
}
