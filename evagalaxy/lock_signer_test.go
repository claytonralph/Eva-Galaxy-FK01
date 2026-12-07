// SPDX-License-Identifier: Apache-2.0
//go:build go1.27

package evagalaxy

import (
	"bytes"
	"context"
	"encoding/json"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

func newLockRequest(t *testing.T, role fk1.Role) LockRequest {
	t.Helper()
	r := LockRequest{Role: role}
	if _, err := rand.Read(r.Session[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(r.Transcript[:]); err != nil {
		t.Fatal(err)
	}
	return r
}
func TestTypedLockSigner(t *testing.T) {
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewLockSigner(id, fk1.Client)
	if err != nil {
		t.Fatal(err)
	}
	r := newLockRequest(t, fk1.Client)
	sig, err := s.SignLock(r)
	if err != nil || !VerifyLockSignature(id.Public(), id.PQPublic(), r, sig) {
		t.Fatal("valid signature", err)
	}
	if _, err := s.SignLock(r); !errors.Is(err, ErrLockSignerConflict) {
		t.Fatal("duplicate", err)
	}
	r.Epoch++
	r.Role = fk1.Server
	if _, err := s.SignLock(r); !errors.Is(err, ErrLockSignerRole) {
		t.Fatal("wrong role", err)
	}
	r.Role = fk1.Client
	if _, err := s.SignLock(r); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLockSigner(nil, fk1.Client); !errors.Is(err, ErrLockSignerUnavailable) {
		t.Fatal(err)
	}
}
func TestLockSignerFraming(t *testing.T) {
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewLockSigner(id, fk1.Server)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := ServeLockSigner(bytes.NewReader([]byte{1}), &out, s); !errors.Is(err, io.ErrUnexpectedEOF) || out.Len() != 0 {
		t.Fatal("partial request", err)
	}
	var req bytes.Buffer
	if _, err := ExchangeLock(bytes.NewReader([]byte{0, 255, 255}), &req, newLockRequest(t, fk1.Server)); !errors.Is(err, ErrLockSignerUnavailable) {
		t.Fatal("oversized response", err)
	}
	if req.Len() != lockRequestSize {
		t.Fatal("wrong frame size")
	}
}
func TestLockSignerCapacity(t *testing.T) {
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewLockSigner(id, fk1.Client)
	if err != nil {
		t.Fatal(err)
	}
	// Populate the accounting set without thousands of unnecessary signatures.
	for i := 0; i < lockSignerCapacity; i++ {
		var k [40]byte
		k[0] = byte(i)
		k[1] = byte(i >> 8)
		s.spent[k] = struct{}{}
	}
	if _, err := s.SignLock(newLockRequest(t, fk1.Client)); !errors.Is(err, ErrLockSignerCapacity) {
		t.Fatal(err)
	}
}
func TestLockSignerNativeProcess(t *testing.T) {
	exe := os.Getenv("EVA_SIGNER_EXECUTABLE")
	if exe == "" {
		requireNative(t)
		t.Skip("native signer executable not supplied")
	}
	dir := t.TempDir()
		if err := os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
	key, pub, unlock := filepath.Join(dir, "identity.key"), filepath.Join(dir, "identity.pub"), filepath.Join(dir, "storage.key")
	if err := GenerateStorageKey(unlock); err != nil {
		t.Fatal(err)
	}
	// Disposable fixture provisioning only. The native service independently loads the encrypted identity.
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.SaveProtectedNew(key, pub, unlock); err != nil {
		t.Fatal(err)
	}
	id = nil
	ed, pq, err := LoadPeerKeys(pub)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-key", key, "-unlock-key", unlock, "-role", "server")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	r := newLockRequest(t, fk1.Server)
	for i := 0; i < 24; i++ {
		r.Epoch = uint64(i)
		sig, err := ExchangeLock(out, in, r)
		if err != nil || !VerifyLockSignature(ed, pq, r, sig) {
			t.Fatalf("epoch %d: %v", i, err)
		}
	}
	if _, err := ExchangeLock(out, in, r); !errors.Is(err, ErrLockSignerConflict) {
		t.Fatal("duplicate", err)
	}
	r.Role = fk1.Client
	if _, err := ExchangeLock(out, in, r); !errors.Is(err, ErrLockSignerRole) {
		t.Fatal("role", err)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child: %v %s", err, stderr.String())
	}
	logs, err := filepath.Glob(filepath.Join(dir, "signer-audit-*.jsonl"))
	if err != nil || len(logs) != 1 { t.Fatalf("audit files: %v %v", logs, err) }
	raw, err := os.ReadFile(logs[0])
	if err != nil { t.Fatal(err) }
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	if len(lines) != 26 { t.Fatalf("audit decisions: %d", len(lines)) }
	for i, line := range lines {
		var e signerAuditEntry
		if err := json.Unmarshal(line, &e); err != nil { t.Fatal(err) }
		want := "signed"
		if i == 24 { want = "conflict" }
		if i == 25 { want = "wrong-role" }
		if e.Sequence != uint64(i+1) || e.Outcome != want || e.Family != "slock" || len(e.SessionHash) != 64 {
			t.Fatalf("audit decision %d: %+v", i, e)
		}
	}
	t.Log("24 signatures, 2 refusals and 26 ordered audit records verified")
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
