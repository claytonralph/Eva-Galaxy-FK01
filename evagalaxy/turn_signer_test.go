//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

func TestLockSignerTurnPolicy(t *testing.T) {
	msg := func(domain string, role fk1.Role, sizes ...int) []byte {
		fields := [][]byte{[]byte(domain),{byte(role)},make([]byte,32),make([]byte,8),make([]byte,32)}
		for _,n := range sizes { fields = append(fields,make([]byte,n)) }
		var b []byte
		for _,f := range fields { b=binary.BigEndian.AppendUint16(b,uint16(len(f)));b=append(b,f...) }
		return b
	}
	a := msg("FK1 turn",fk1.Client,1184,32)
	b := msg("FK1 resp",fk1.Client,32,1088,32,1184)
	c := msg("FK1 fin",fk1.Client,32,1088,32,1184,1088)
	for _,v := range [][]byte{a,b,c} { if _,err := parseTurnRequest(v);err != nil {t.Fatal(err)} }
	for _,v := range [][]byte{nil,a[:len(a)-1],msg("other",fk1.Client,1184,32),msg("FK1 turn",fk1.Client,32,32)} {
		if _,err := parseTurnRequest(v);!errors.Is(err,ErrTurnSignerPolicy) {t.Fatal("policy accepted malformed input",err)}
	}
	exe := os.Getenv("EVA_SIGNER_EXECUTABLE")
	if exe == "" {requireNative(t);t.Skip("native signer not supplied")}
	dir := t.TempDir()
		if err := os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
	key,pub,unlock := filepath.Join(dir,"id.key"),filepath.Join(dir,"id.pub"),filepath.Join(dir,"unlock.key")
	id,err := GeneratePQIdentity()
	if err != nil {t.Fatal(err)}
	if err := GenerateStorageKey(unlock);err != nil {t.Fatal(err)}
	if err := id.SaveProtectedNew(key,pub,unlock);err != nil {t.Fatal(err)}
	child,err := StartLockSignerClient(exe,key,unlock,fk1.Client,id.Public(),id.PQPublic(),3*time.Second)
	if err != nil {t.Fatal(err)}
	defer child.Close()
	for _,v := range [][]byte{a,b,c} {
		sig,err := child.Sign(v)
		if err != nil || !verifyTurn(id.Public(),id.PQPublic(),v,sig) {t.Fatal("typed signature",err)}
	}
	if _,err := child.Sign(msg("FK1 turn",fk1.Server,1184,32));!errors.Is(err,ErrLockSignerRole){t.Fatal("role refusal",err)}
	t.Log("three native typed TURN signature families verified; malformed and wrong-role requests refused")
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
