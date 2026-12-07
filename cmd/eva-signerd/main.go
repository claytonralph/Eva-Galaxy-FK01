// SPDX-License-Identifier: Apache-2.0
// Candidate v0.3 typed LOCK signer. Not connected to the v0.2 application.
package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "keygen": return provision(args[1:])
		case "identity-check": return identityCheck(args[1:])
		case "rewrap": return rewrap(args[1:])
		case "import-pem": return importPEM(args[1:])
		}
	}
	fs := flag.NewFlagSet("eva-signerd", flag.ContinueOnError)
	key := fs.String("key", "", "encrypted identity path")
	unlock := fs.String("unlock-key", "", "separately protected storage key path")
	passphrase := fs.String("passphrase-file","","separately protected passphrase file")
	role := fs.String("role", "", "client or server")
	echo:=fs.Bool("echo-consent",false,"enable typed ECHO-R signing policy")
	auditDir := fs.String("audit-dir", "", "existing audit directory (default: identity directory)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *key == "" || (*unlock == "") == (*passphrase == "") {
		return fmt.Errorf("expected -key, exactly one of -unlock-key or -passphrase-file, and -role")
	}
	var r fk1.Role
	switch *role {
	case "client":
		r = fk1.Client
	case "server":
		r = fk1.Server
	default:
		return fmt.Errorf("invalid signer role")
	}
	id, err := loadEncrypted(*key,*unlock,*passphrase)
	if err != nil {
		return err
	}
	signer, err := evagalaxy.NewLockSigner(id, r)
	if err != nil {
		return err
	}
	if *echo{if err:=signer.EnableEchoReceipts();err!=nil{return err}}
	if *auditDir == "" { *auditDir = filepath.Dir(*key) }
	journal, err := evagalaxy.NewSignerAudit(*auditDir)
	if err != nil { return err }
	defer journal.Close()
	return evagalaxy.ServeAuditedLockSigner(os.Stdin, os.Stdout, signer, journal)
}
// Provision in a separate process. The application receives public fingerprints only.
func provision(args []string) error {
	fs := flag.NewFlagSet("eva-signerd keygen", flag.ContinueOnError)
	dir := fs.String("dir", "", "new identity directory")
	storage := fs.String("unlock-key", "", "optional new external storage-key path")
	passphrase := fs.String("passphrase-file","","existing separately protected passphrase file")
	if err := fs.Parse(args); err != nil { return err }
	if *dir == "" || fs.NArg() != 0 || (*storage!=""&&*passphrase!="") { return fmt.Errorf("expected -dir NEW_DIRECTORY and one storage mode") }
	if err := os.Mkdir(*dir, 0700); err != nil { return err }
	key, pub := filepath.Join(*dir, "identity.key"), filepath.Join(*dir, "identity.pub")
	unlock := *storage
	if unlock == "" { unlock = filepath.Join(*dir, "storage.key") }
	ok, createdUnlock := false, false
	defer func(){
		if !ok {
			os.Remove(key); os.Remove(pub)
			if createdUnlock { os.Remove(unlock) }
			os.Remove(*dir)
		}
	}()
	id, err := evagalaxy.GeneratePQIdentity()
	if err != nil { return err }
	if *passphrase!=""{
		if err:=id.SavePassphraseIdentityNew(key,pub,*passphrase);err!=nil{return err}
	}else{
		if err := evagalaxy.GenerateStorageKey(unlock); err != nil { return err }
		createdUnlock=true
		if err := id.SaveProtectedNew(key,pub,unlock);err!=nil{return err}
	}
	journal, err := evagalaxy.NewSignerAudit(*dir)
	if err != nil { return err }
	if err := journal.RecordProvision(); err != nil { journal.Close(); return err }
	if err := journal.Close(); err != nil { return err }
	ok = true
	fmt.Printf("public=%s\nEd25519 SHA-256 %x\nML-DSA-65 SHA-256 %x\n", pub, sha256.Sum256(id.Public()), sha256.Sum256(id.PQPublic()))
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
