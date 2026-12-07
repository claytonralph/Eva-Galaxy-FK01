// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

// SignerAudit is a signer-owned, per-invocation append-only-by-convention
// journal. It is NOT tamper-resistant against another process with write
// access to the directory, the same OS account, or an administrator.
type SignerAudit struct {
	file *os.File
	sequence uint64
}

type signerAuditEntry struct {
	Time string `json:"time"`
	Sequence uint64 `json:"sequence"`
	Family string `json:"family"`
	SessionHash string `json:"session_hash,omitempty"`
	Epoch *uint64 `json:"epoch,omitempty"`
	Role string `json:"role,omitempty"`
	Outcome string `json:"outcome"`
}

// NewSignerAudit creates a new owner-mode file in an existing directory.
// It never reopens an existing log. Windows permissions depend on ACLs.
func NewSignerAudit(dir string) (*SignerAudit, error) {
	info, err := os.Lstat(dir)
	if err != nil { return nil,err }
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil,errors.New("signer audit directory must be a real directory")
	}
	if err := checkPrivateMode(info); err != nil { return nil,err }
	f, err := os.CreateTemp(dir, "signer-audit-*.jsonl")
	if err != nil { return nil, err }
	return &SignerAudit{file:f}, nil
}

func (a *SignerAudit) Close() error { return a.file.Close() }

func (a *SignerAudit) write(e signerAuditEntry) error {
	if a == nil || a.file == nil { return errors.New("audit unavailable") }
	a.sequence++
	e.Sequence = a.sequence
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	b, err := json.Marshal(e)
	if err != nil { return err }
	if err := writeLockBytes(a.file, append(b, '\n')); err != nil { return err }
	return a.file.Sync()
}

func (a *SignerAudit) RecordProvision() error {
	return a.write(signerAuditEntry{Family:"provision", Outcome:"created"})
}

func (a *SignerAudit) RecordLock(r LockRequest, status byte) error {
	hash := sha256.Sum256(r.Session[:])
	outcome := "unavailable"
	switch status {
	case 0: outcome = "signed"
	case 1: outcome = "conflict"
	case 2: outcome = "wrong-role"
	case 3: outcome = "capacity"
	}
	role := "invalid"
	if r.Role == fk1.Client { role = "client" }
	if r.Role == fk1.Server { role = "server" }
	return a.write(signerAuditEntry{Family:"slock", SessionHash:hex.EncodeToString(hash[:]), Epoch:&r.Epoch, Role:role, Outcome:outcome})
}

func (a *SignerAudit) RecordTurn(m turnMetadata,status byte) error {
	hash := sha256.Sum256(m.session[:])
	role := "invalid"
	if m.role == fk1.Client { role = "client" }
	if m.role == fk1.Server { role = "server" }
	outcome := "unavailable"
	switch status {
	case 0: outcome = "signed"
	case 2: outcome = "wrong-role"
	case 5: outcome = "policy-refusal"
	}
	family := m.family
	if family == "" { family = "turn-invalid" }
	return a.write(signerAuditEntry{Family:family,SessionHash:hex.EncodeToString(hash[:]),Epoch:&m.epoch,Role:role,Outcome:outcome})
}

func (a *SignerAudit) RecordTLS(family string, role fk1.Role, ok bool) error {
	outcome := "policy-refusal"
	if ok { outcome = "signed" }
	name := "invalid"
	if role == fk1.Client { name = "client" }
	if role == fk1.Server { name = "server" }
	return a.write(signerAuditEntry{Family:family,Role:name,Outcome:outcome})
}

func (a *SignerAudit) RecordRewrap() error {
	return a.write(signerAuditEntry{Family:"storage-rewrap",Outcome:"created"})
}

func (a *SignerAudit) RecordEcho(role fk1.Role,ok bool)error{
	name:="invalid"
	if role==fk1.Client{name="client"}
	if role==fk1.Server{name="server"}
	outcome:="policy-refusal"
	if ok{outcome="signed"}
	return a.write(signerAuditEntry{Family:"echo-r",Role:name,Outcome:outcome})
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
