// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

// The local signer accepts only the existing, length-delimited FK-1 TURN
// signature families. This is an IPC policy, not proof of transcript truth.
const turnRequestMarker byte = 255
const maxTurnRequest = 4096
const maxTurnDecisionsPerSecond = 128

var ErrTurnSignerPolicy = errors.New("turn signer: request outside policy")

type turnMetadata struct {
	family string
	role fk1.Role
	session [32]byte
	epoch uint64
}

func parseTurnRequest(msg []byte) (turnMetadata, error) {
	var m turnMetadata
	if len(msg) == 0 || len(msg) > maxTurnRequest { return m, ErrTurnSignerPolicy }
	fields := make([][]byte, 0, 10)
	for len(msg) != 0 {
		if len(msg) < 2 || len(fields) == 10 { return m, ErrTurnSignerPolicy }
		n := int(binary.BigEndian.Uint16(msg))
		msg = msg[2:]
		if n > len(msg) { return m, ErrTurnSignerPolicy }
		fields = append(fields, msg[:n])
		msg = msg[n:]
	}
	if len(fields) < 5 { return m, ErrTurnSignerPolicy }
	var lengths []int
	switch string(fields[0]) {
	case "FK1 turn": m.family = "turn"; lengths = []int{8,1,32,8,32,1184,32}
	case "FK1 resp": m.family = "resp"; lengths = []int{8,1,32,8,32,32,1088,32,1184}
	case "FK1 fin": m.family = "fin"; lengths = []int{7,1,32,8,32,32,1088,32,1184,1088}
	default: return m, ErrTurnSignerPolicy
	}
	if len(fields) != len(lengths) { return m, ErrTurnSignerPolicy }
	for i,n := range lengths { if len(fields[i]) != n { return m, ErrTurnSignerPolicy } }
	m.role = fk1.Role(fields[1][0])
	if m.role != fk1.Client && m.role != fk1.Server { return m, ErrTurnSignerPolicy }
	copy(m.session[:], fields[2])
	m.epoch = binary.BigEndian.Uint64(fields[3])
	return m,nil
}

func (s *LockSigner) signTurn(msg []byte, m turnMetadata) ([]byte,error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.role != s.role { return nil, ErrLockSignerRole }
	now := time.Now()
	if s.turnWindow.IsZero() || now.Sub(s.turnWindow) >= time.Second {
		s.turnWindow, s.turnDecisions = now, 0
	}
	if s.turnDecisions >= maxTurnDecisionsPerSecond { return nil, ErrTurnSignerPolicy }
	s.turnDecisions++
	sig,err := s.signer.Sign(msg)
	if err != nil || len(sig) == 0 || len(sig) > lockSignatureLimit { return nil,ErrLockSignerUnavailable }
	return sig,nil
}

func serveTurnRequest(in io.Reader, out io.Writer, s *LockSigner, audit *SignerAudit) error {
	var header [2]byte
	if _,err := io.ReadFull(in,header[:]);err != nil { return err }
	n := int(binary.BigEndian.Uint16(header[:]))
	if n == 0 || n > maxTurnRequest { return ErrTurnSignerPolicy }
	msg := make([]byte,n)
	if _,err := io.ReadFull(in,msg);err != nil { return err }
	m,err := parseTurnRequest(msg)
	var sig []byte
	var status byte
	if err != nil { status = 5 } else {
		sig,err = s.signTurn(msg,m)
		switch {
		case err == nil:
		case errors.Is(err,ErrLockSignerRole): status = 2
		case errors.Is(err,ErrTurnSignerPolicy): status = 5
		default: status = 4
		}
	}
	if audit != nil {
		if err := audit.RecordTurn(m,status);err != nil { return err }
	}
	if status != 0 { sig = nil }
	reply := binary.BigEndian.AppendUint16([]byte{status},uint16(len(sig)))
	if err := writeLockBytes(out,append(reply,sig...));err != nil { return err }
	if status == 4 { return ErrLockSignerUnavailable }
	return nil
}

func exchangeTurn(in io.Reader,out io.Writer,msg []byte) ([]byte,error) {
	if len(msg) == 0 || len(msg) > maxTurnRequest { return nil,ErrTurnSignerPolicy }
	frame := binary.BigEndian.AppendUint16([]byte{turnRequestMarker},uint16(len(msg)))
	if err := writeLockBytes(out,append(frame,msg...));err != nil { return nil,ErrLockSignerUnavailable }
	var header [3]byte
	if _,err := io.ReadFull(in,header[:]);err != nil { return nil,ErrLockSignerUnavailable }
	n := int(binary.BigEndian.Uint16(header[1:]))
	if header[0] != 0 {
		if n != 0 { return nil,ErrLockSignerUnavailable }
		if header[0] == 2 { return nil,ErrLockSignerRole }
		if header[0] == 5 { return nil,ErrTurnSignerPolicy }
		return nil,ErrLockSignerUnavailable
	}
	if n == 0 || n > lockSignatureLimit { return nil,ErrLockSignerUnavailable }
	sig := make([]byte,n)
	if _,err := io.ReadFull(in,sig);err != nil { return nil,ErrLockSignerUnavailable }
	return sig,nil
}

func verifyTurn(ed ed25519.PublicKey,pq []byte,msg,sig []byte) bool {
	if pqImpl == nil { return false }
	pv,err := pqImpl.verifier(pq)
	if err != nil { return false }
	return (fk1.CompositeVerifier{Label:pqContext,A:pv,B:fk1.Ed25519Verifier(ed)}).Verify(msg,sig)
}

// Sign implements the existing FK-1 Signer interface for TURN only.
// Confirmation signatures continue through the typed SignLock method.
func (c *LockSignerClient) Sign(msg []byte) ([]byte,error) {
	m,err := parseTurnRequest(msg)
	if err != nil { return nil,err }
	if m.role != c.role { return nil,ErrLockSignerRole }
	return c.exchange(context.Background(),func()([]byte,error){
		return exchangeTurn(c.out,c.in,msg)
	},func(sig []byte)bool{return verifyTurn(c.ed,c.pq,msg,sig)})
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
