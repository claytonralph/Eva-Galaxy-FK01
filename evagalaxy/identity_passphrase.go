// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
)

const passphraseHeader = "EVA-GALAXY PRIVATE PASSPHRASE STORAGE v1\n"
const passphraseIterations = 600000
const passphraseSaltSize = 16

// The exact secret-file bytes are used as a passphrase. The file must be
// separately protected; the application passes only its path to the signer.
// No derived storage key is persisted. Go memory erasure is best effort.
func passphraseAEAD(path string,salt []byte)(cipher.AEAD,error){
	f,err:=openIdentityFile(path,true)
	if err!=nil{return nil,err}
	defer f.Close()
	password,err:=io.ReadAll(io.LimitReader(f,1025))
	if err!=nil{return nil,err}
	defer clear(password)
	if len(password)<16||len(password)>1024{return nil,errors.New("passphrase file must contain 16 to 1024 bytes")}
	key,err:=pbkdf2.Key(sha256.New,string(password),salt,passphraseIterations,32)
	if err!=nil{return nil,err}
	defer clear(key)
	block,err:=aes.NewCipher(key)
	if err!=nil{return nil,err}
	return cipher.NewGCM(block)
}

func (i *Identity) SavePassphraseIdentityNew(privPath,pubPath,secretPath string)error{
	var salt [passphraseSaltSize]byte
	if _,err:=rand.Read(salt[:]);err!=nil{return err}
	a,err:=passphraseAEAD(secretPath,salt[:])
	if err!=nil{return err}
	priv,pub,err:=i.identityPEM()
	if err!=nil{return err}
	defer clear(priv)
	nonce:=make([]byte,a.NonceSize())
	if _,err:=rand.Read(nonce);err!=nil{return err}
	header:=append([]byte(passphraseHeader),salt[:]...)
	out:=append(bytes.Clone(header),nonce...)
	out=a.Seal(out,nonce,priv,header)
	return saveIdentityPair(privPath,pubPath,out,pub)
}

// Explicit passphrase mode never falls back to raw-key or plaintext loading.
func LoadPassphraseIdentity(path,secretPath string)(*Identity,error){
	f,err:=openIdentityFile(path,true)
	if err!=nil{return nil,err}
	defer f.Close()
	const limit=8192
	b,err:=io.ReadAll(io.LimitReader(f,limit+1))
	if err!=nil{return nil,err}
	n:=len(passphraseHeader)+passphraseSaltSize
	if len(b)>limit||len(b)<n||!bytes.HasPrefix(b,[]byte(passphraseHeader)){
		return nil,errors.New("invalid passphrase identity envelope")
	}
	a,err:=passphraseAEAD(secretPath,b[len(passphraseHeader):n])
	if err!=nil{return nil,err}
	if len(b)<n+a.NonceSize()+a.Overhead(){return nil,errors.New("invalid passphrase identity length")}
	plain,err:=a.Open(nil,b[n:n+a.NonceSize()],b[n+a.NonceSize():],b[:n])
	if err!=nil{return nil,errors.New("passphrase identity authentication failed")}
	defer clear(plain)
	blk,pq,err:=parseIdentityPEM(bytes.NewReader(plain),"PRIVATE KEY",pemPQSeed)
	if err!=nil{return nil,err}
	return identityFromBlocks(blk,pq)
}
