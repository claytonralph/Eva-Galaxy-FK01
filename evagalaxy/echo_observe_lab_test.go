//go:build echo_observe_lab && go1.27

package evagalaxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

type labObservation struct {
	Count   uint64 `json:"confirmed_epochs"`
	Session string `json:"session_digest"`
	Digest  string `json:"transcript_digest"`
}
type labSignedObservation struct {
	Role        string         `json:"role"`
	Observation labObservation `json:"observation"`
	Ed          []byte         `json:"ed25519_signature"`
	PQ          []byte         `json:"mldsa65_signature"`
}
type labPin struct {
	Role string `json:"role"`
	Ed   []byte `json:"ed25519_public"`
	PQ   []byte `json:"mldsa65_public"`
}

const labContext = "EVA ECHO-R local confirmed observation lab v1"

func labSnapshot(c *Conn) labObservation {
	c.mu.Lock()
	defer c.mu.Unlock()
	count, sid, digest := c.sess.LabConfirmedObservation()
	return labObservation{count, hex.EncodeToString(sid[:]), hex.EncodeToString(digest[:])}
}
func labStatement(role string, o labObservation) []byte {
	// Fixed-length session and digest fields, role and experiment domain explicit.
	var b bytes.Buffer
	b.WriteString(labContext)
	b.WriteByte(0)
	b.WriteString(role)
	b.WriteByte(0)
	binary.Write(&b, binary.BigEndian, o.Count)
	b.WriteString(o.Session)
	b.WriteString(o.Digest)
	return b.Bytes()
}
func labSign(t *testing.T, role string, id *Identity, o labObservation) labSignedObservation {
	t.Helper()
	msg := labStatement(role, o)
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), id.pqSeed)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sk.Sign(nil, msg, &mldsa.Options{Context: labContext})
	if err != nil {
		t.Fatal(err)
	}
	return labSignedObservation{role, o, ed25519.Sign(id.priv, msg), sig}
}
func labVerify(t *testing.T, p labPin, r labSignedObservation) {
	t.Helper()
	if p.Role != r.Role {
		t.Fatal("role mismatch")
	}
	msg := labStatement(r.Role, r.Observation)
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), p.PQ)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(p.Ed, msg, r.Ed) || mldsa.Verify(pk, msg, r.PQ, &mldsa.Options{Context: labContext}) != nil {
		t.Fatal("sample statement verification")
	}
}
func TestLocalConfirmedObservation(t *testing.T) {
	s, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	// Pins are selected from the actual configured sample identities, before receipt generation.
	pins := []labPin{{"client", c.Public(), c.PQPublic()}, {"server", s.Public(), s.PQPublic()}}
	client, server := pipePair(t, fastCfg(c, s), fastCfg(s, c), nil)
	if client.Stats().Profile != "eva-galaxy/0.2+mldsa65" {
		t.Fatal("wrong profile")
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 8; i++ {
			m, e := server.Recv()
			if e != nil {
				done <- e
				return
			}
			if e = server.Send(m.Data); e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	var receipts []labSignedObservation
	var last uint64
	for i := 0; i < 8; i++ {
		sample := []byte(fmt.Sprintf("ordinary sample %d", i))
		if e := client.Send(sample); e != nil {
			t.Fatal(e)
		}
		m, e := client.Recv()
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(m.Data, sample) {
			t.Fatal("reply mismatch")
		}
		deadline := time.Now().Add(time.Second)
		for {
			a, b := labSnapshot(client), labSnapshot(server)
			if a.Count == b.Count && a.Count > last {
				if a != b {
					t.Fatal("confirmed observations disagree")
				}
				ra, rb := labSign(t, "client", c, a), labSign(t, "server", s, b)
				labVerify(t, pins[0], ra)
				labVerify(t, pins[1], rb)
				receipts = append(receipts, ra, rb)
				last = a.Count
				t.Logf("sample=%d confirmed=%d signed_observations=2 verified=2", i+1, last)
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no aligned confirmed checkpoint")
			}
			time.Sleep(time.Millisecond)
		}
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if out := os.Getenv("ECHO_OBSERVATION_OUT"); out != "" {
		if e := os.MkdirAll(out, 0700); e != nil {
			t.Fatal(e)
		}
		for _, v := range []struct {
			name  string
			value any
		}{{"trusted-sample-pins.json", pins}, {"confirmed-observations.json", receipts}} {
			b, e := json.MarshalIndent(v.value, "", "  ")
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(out+"/"+v.name, append(b, '\n'), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	t.Logf("records=8 checkpoint_pairs=%d signatures=%d", len(receipts)/2, len(receipts)*2)
}

// Verify the saved output of the bounded local experiment without its private keys.
func TestSavedLocalConfirmedObservation(t *testing.T) {
	dir := os.Getenv("ECHO_OBSERVATION_OUT")
	if dir == "" {
		t.Skip("no saved observation directory selected")
	}
	var pins []labPin
	var receipts []labSignedObservation
	for _, v := range []struct {
		name  string
		value any
	}{{"trusted-sample-pins.json", &pins}, {"confirmed-observations.json", &receipts}} {
		b, e := os.ReadFile(dir + "/" + v.name)
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(b, v.value); e != nil {
			t.Fatal(e)
		}
	}
	if len(pins) != 2 || pins[0].Role != "client" || pins[1].Role != "server" || len(receipts) != 16 {
		t.Fatal("unexpected sample evidence shape")
	}
	var last uint64
	session := receipts[0].Observation.Session
	for i := 0; i < len(receipts); i += 2 {
		a, b := receipts[i], receipts[i+1]
		if a.Observation != b.Observation || a.Observation.Session != session || a.Observation.Count <= last {
			t.Fatal("sample checkpoint sequence mismatch")
		}
		for _, s := range []string{a.Observation.Session, a.Observation.Digest} {
			raw, e := hex.DecodeString(s)
			if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != s {
				t.Fatal("invalid sample digest")
			}
		}
		labVerify(t, pins[0], a)
		labVerify(t, pins[1], b)
		last = a.Observation.Count
	}
	t.Logf("saved checkpoint pairs=%d signatures=%d verified; last confirmed=%d", len(receipts)/2, len(receipts)*2, last)
}
