// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

package evagalaxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"time"
)

// Identity is an endpoint's long-term signing key. It authenticates the TLS
// handshake (as a self-signed certificate that the peer pins) and every FK-1
// turn.
//
// The Ed25519 key always exists (TLS certificate + classical half of the
// turn signature). An identity may also hold an ML-DSA-65 key (v0.2, needs a
// Go 1.27 build): FK-1 turns are then signed with BOTH (AND-composite), so a
// quantum attacker who breaks Ed25519 still cannot forge a turn.
//
// Not covered: the TLS handshake itself stays Ed25519-authenticated, so
// epoch 0 is only classically authenticated (see SECURITY.md). Recorded
// traffic is unaffected: its confidentiality rests on ML-KEM.
type Identity struct {
	priv   ed25519.PrivateKey
	pqSeed []byte // ML-DSA-65 private seed (nil: classical identity)
	pqPub  []byte
}

// PEM block types for the optional post-quantum key.
const (
	pemPQSeed = "EVA-GALAXY ML-DSA-65 SEED"
	pemPQPub  = "EVA-GALAXY ML-DSA-65 PUBLIC KEY"
)

// GeneratePQIdentity creates an identity with Ed25519 AND ML-DSA-65 keys.
// It fails unless the binary was built with Go 1.27+ (see PQAvailable).
func GeneratePQIdentity() (*Identity, error) {
	if pqImpl == nil {
		return nil, ErrNoPQ
	}
	id, err := GenerateIdentity()
	if err != nil {
		return nil, err
	}
	seed, err := pqImpl.generate()
	if err != nil {
		return nil, err
	}
	if err := id.setPQ(seed); err != nil {
		return nil, err
	}
	return id, nil
}

func (i *Identity) setPQ(seed []byte) error {
	if pqImpl == nil {
		return ErrNoPQ
	}
	_, pub, err := pqImpl.signer(seed)
	if err != nil {
		return err
	}
	i.pqSeed, i.pqPub = seed, pub
	return nil
}

// PQPublic returns the ML-DSA-65 public key (nil for a classical identity).
func (i *Identity) PQPublic() []byte { return i.pqPub }

// ErrNoPQ: this binary has no post-quantum signature (build with Go 1.27+).
var ErrNoPQ = errors.New("evagalaxy: post-quantum signatures need a Go 1.27+ build (crypto/mldsa)")

// GenerateIdentity creates a new random identity.
func GenerateIdentity() (*Identity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{priv: priv}, nil
}

// Public returns the identity's public key, which peers pin.
func (i *Identity) Public() ed25519.PublicKey { return i.priv.Public().(ed25519.PublicKey) }

// Fingerprint is a short, human-comparable digest of a public key.
func Fingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:16])
}

// identityPEM prepares both files before either path is opened.
func (i *Identity) identityPEM() ([]byte, []byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(i.priv)
	if err != nil {
		return nil, nil, err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	pubDER, err := x509.MarshalPKIXPublicKey(i.Public())
	if err != nil {
		return nil, nil, err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	if i.pqSeed != nil {
		privPEM = append(privPEM, pem.EncodeToMemory(&pem.Block{Type: pemPQSeed, Bytes: i.pqSeed})...)
		pubPEM = append(pubPEM, pem.EncodeToMemory(&pem.Block{Type: pemPQPub, Bytes: i.pqPub})...)
	}
	return privPEM, pubPEM, nil
}

// Save provisions a new PEM pair without replacing existing paths.
// This is an intentional change from the legacy overwrite behaviour.
func (i *Identity) Save(privPath, pubPath string) error {
	return i.SaveNew(privPath, pubPath)
}

// readIdentityPEM reads a bounded, canonical keygen-format identity file.
// A trusted directory is still required; parsing does not establish trust.
func readIdentityPEM(path, firstType, secondType string) (*pem.Block, *pem.Block, error) {
	f, err := openIdentityFile(path, firstType == "PRIVATE KEY")
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	return parseIdentityPEM(f, firstType, secondType)
}

func parseIdentityPEM(f io.Reader, firstType, secondType string) (*pem.Block, *pem.Block, error) {
	const limit = 8192
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > limit {
		return nil, nil, errors.New("evagalaxy: identity file exceeds size limit")
	}
	first, rest := pem.Decode(b)
	if first == nil || first.Type != firstType || len(first.Headers) != 0 {
		return nil, nil, errors.New("evagalaxy: invalid identity PEM block")
	}
	canonical := pem.EncodeToMemory(first)
	var second *pem.Block
	if len(rest) != 0 {
		var tail []byte
		second, tail = pem.Decode(rest)
		if second == nil || second.Type != secondType || len(second.Headers) != 0 || len(tail) != 0 {
			return nil, nil, errors.New("evagalaxy: invalid composite identity PEM")
		}
		canonical = append(canonical, pem.EncodeToMemory(second)...)
	}
	if !bytes.Equal(b, canonical) {
		return nil, nil, errors.New("evagalaxy: noncanonical identity PEM")
	}
	return first, second, nil
}

// LoadIdentity reads a canonical private key written by Save.
func LoadIdentity(path string) (*Identity, error) {
	blk, pq, err := readIdentityPEM(path, "PRIVATE KEY", pemPQSeed)
	if err != nil {
		return nil, err
	}
	return identityFromBlocks(blk, pq)
}

func identityFromBlocks(blk, pq *pem.Block) (*Identity, error) {
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("evagalaxy: identity key must be Ed25519")
	}
	id := &Identity{priv: priv}
	if pq != nil {
		if err := id.setPQ(pq.Bytes); err != nil {
			return nil, err
		}
	}
	return id, nil
}

// LoadPeerKeys reads a canonical public identity written by Save. Composite
// identities require a build that supports their full validation.
func LoadPeerKeys(path string) (ed25519.PublicKey, []byte, error) {
	blk, pq, err := readIdentityPEM(path, "PUBLIC KEY", pemPQPub)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, nil, errors.New("evagalaxy: peer key must be Ed25519")
	}
	if pq != nil {
		if pqImpl == nil {
			return nil, nil, ErrNoPQ
		}
		if _, err := pqImpl.verifier(pq.Bytes); err != nil {
			return nil, nil, err
		}
		return pub, pq.Bytes, nil
	}
	return pub, nil, nil
}

// LoadPeer returns the classical public component after validating the full file.
func LoadPeer(path string) (ed25519.PublicKey, error) {
	pub, _, err := LoadPeerKeys(path)
	return pub, err
}

// certificate builds a short-lived self-signed certificate for the identity
// key. Trust comes from pinning the key, not from the certificate chain.
func (i *Identity) certificate() (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "eva-galaxy " + Fingerprint(i.Public())},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, i.Public(), i.priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: i.priv}, nil
}
