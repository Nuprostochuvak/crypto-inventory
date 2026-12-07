// FAKE test fixture for crypto-inventory.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
)

func main() {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	_ = k
}
