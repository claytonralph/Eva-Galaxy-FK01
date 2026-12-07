// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
)

func loadEncrypted(key,unlock,passphrase string)(*evagalaxy.Identity,error){
	if passphrase!=""{
		if unlock!=""{return nil,errors.New("select one storage mode")}
		return evagalaxy.LoadPassphraseIdentity(key,passphrase)
	}
	if unlock==""{unlock=filepath.Join(filepath.Dir(key),"storage.key")}
	return evagalaxy.LoadProtectedIdentity(key,unlock)
}
func checkPins(id *evagalaxy.Identity,public string)(*evagalaxy.Identity,error){
	ed,pq,err:=evagalaxy.LoadPeerKeys(public)
	if err!=nil{return nil,err}
	if len(pq)!=1952||!bytes.Equal(ed,id.Public())||!bytes.Equal(pq,id.PQPublic()){
		return nil,errors.New("identity public pins do not match")
	}
	return id,nil
}
func checkedIdentity(dir,unlock,passphrase string)(*evagalaxy.Identity,error){
	id,err:=loadEncrypted(filepath.Join(dir,"identity.key"),unlock,passphrase)
	if err!=nil{return nil,err}
	return checkPins(id,filepath.Join(dir,"identity.pub"))
}
func printPins(id *evagalaxy.Identity){
	fmt.Printf("Ed25519 SHA-256 %x\nML-DSA-65 SHA-256 %x\n",sha256.Sum256(id.Public()),sha256.Sum256(id.PQPublic()))
}
func identityCheck(args []string)error{
	fs:=flag.NewFlagSet("identity-check",flag.ContinueOnError)
	dir:=fs.String("dir","","existing identity directory")
	unlock:=fs.String("unlock-key","","existing external unlock file")
	passphrase:=fs.String("passphrase-file","","existing passphrase file")
	if err:=fs.Parse(args);err!=nil{return err}
	if *dir==""||fs.NArg()!=0{return errors.New("expected -dir")}
	id,err:=checkedIdentity(*dir,*unlock,*passphrase)
	if err!=nil{return err}
	printPins(id)
	return nil
}

// storeCopy creates a verified distinct encrypted copy; the original is not
// modified, and no old signing identity or storage secret is revoked.
func storeCopy(id *evagalaxy.Identity,dst,unlock,passphrase string)error{
	if unlock!=""&&passphrase!=""{return errors.New("select one destination storage mode")}
	if err:=os.Mkdir(dst,0700);err!=nil{return err}
	key,pub:=filepath.Join(dst,"identity.key"),filepath.Join(dst,"identity.pub")
	createdUnlock,ok:=false,false
	defer func(){
		if !ok{
			os.Remove(key);os.Remove(pub)
			if createdUnlock{os.Remove(unlock)}
			os.Remove(dst)
		}
	}()
	if passphrase!=""{
		if err:=id.SavePassphraseIdentityNew(key,pub,passphrase);err!=nil{return err}
	}else{
		if unlock==""{unlock=filepath.Join(dst,"storage.key")}
		if err:=evagalaxy.GenerateStorageKey(unlock);err!=nil{return err}
		createdUnlock=true
		if err:=id.SaveProtectedNew(key,pub,unlock);err!=nil{return err}
	}
	check,err:=checkedIdentity(dst,unlock,passphrase)
	if err!=nil{return err}
	if !bytes.Equal(check.Public(),id.Public())||!bytes.Equal(check.PQPublic(),id.PQPublic()){
		return errors.New("copied identity changed")
	}
	journal,err:=evagalaxy.NewSignerAudit(dst)
	if err!=nil{return err}
	if err:=errors.Join(journal.RecordRewrap(),journal.Close());err!=nil{return err}
	ok=true
	printPins(check)
	fmt.Println("New encrypted copy verified; original retained. Stop endpoints before switching paths.")
	return nil
}
func rewrap(args []string)error{
	fs:=flag.NewFlagSet("rewrap",flag.ContinueOnError)
	src:=fs.String("dir","","existing identity directory")
	oldUnlock:=fs.String("unlock-key","","existing external unlock file")
	oldPass:=fs.String("passphrase-file","","existing passphrase file")
	dst:=fs.String("out","","new identity directory")
	newUnlock:=fs.String("new-unlock-key","","new external unlock file")
	newPass:=fs.String("new-passphrase-file","","destination passphrase file")
	if err:=fs.Parse(args);err!=nil{return err}
	if *src==""||*dst==""||fs.NArg()!=0{return errors.New("expected -dir and -out")}
	id,err:=checkedIdentity(*src,*oldUnlock,*oldPass)
	if err!=nil{return err}
	return storeCopy(id,*dst,*newUnlock,*newPass)
}

// Import is explicit, offline, non-destructive and verifies both original
// public pins. It does not silently accept plaintext for network service.
func importPEM(args []string)error{
	fs:=flag.NewFlagSet("import-pem",flag.ContinueOnError)
	key:=fs.String("key","","existing legacy private PEM")
	public:=fs.String("public","","existing legacy public PEM")
	dst:=fs.String("out","","new identity directory")
	passphrase:=fs.String("passphrase-file","","destination passphrase file")
	if err:=fs.Parse(args);err!=nil{return err}
	if *key==""||*public==""||*dst==""||*passphrase==""||fs.NArg()!=0{
		return errors.New("expected -key -public -out -passphrase-file")
	}
	id,err:=evagalaxy.LoadIdentity(*key)
	if err!=nil{return err}
	id,err=checkPins(id,*public)
	if err!=nil{return err}
	return storeCopy(id,*dst,"",*passphrase)
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
