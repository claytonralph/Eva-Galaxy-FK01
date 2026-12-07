//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import(
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
	"github.com/claytonralph/Eva-Galaxy-FK01/internal/echoreceipt"
)

const echoRequestMarker byte=253
var errEchoPolicy=errors.New("echo receipt: signer policy refused request")

// EnableEchoReceipts is an explicit per-child setting before serving IPC.
// It does not attest remote consent; authenticated ALPN handles that.
func(s *LockSigner) EnableEchoReceipts()error{
	s.mu.Lock();defer s.mu.Unlock()
	if s.echoEnabled||len(s.spent)!=0{return errEchoPolicy}
	s.echoEnabled=true
	s.echoEvidence=make(map[[40]byte][32]byte)
	s.echoLast=make(map[string]echoChain)
	return nil
}

func(s *LockSigner) rememberEchoSignLocked(r LockRequest){
	if !s.echoEnabled||r.Epoch==^uint64(0){return}
	var k [40]byte
	h:=sha256.Sum256(r.Session[:]);copy(k[:32],h[:])
	binary.BigEndian.PutUint64(k[32:],r.Epoch+1)
	s.echoEvidence[k]=r.Transcript
}

func echoRole(role fk1.Role)string{
	if role==fk1.Client{return "client"}
	if role==fk1.Server{return "server"}
	return ""
}
func(s *LockSigner) signEcho(r echoreceipt.Receipt)(echoreceipt.Receipt,error){
	s.mu.Lock();defer s.mu.Unlock()
	if !s.echoEnabled||s.identity==nil||r.Role!=echoRole(s.role)||len(r.Ed)!=0||len(r.PQ)!=0{return r,errEchoPolicy}
	body,err:=echoreceipt.BodyFor(echoreceipt.V1Format,r)
	if err!=nil{return r,errEchoPolicy}
	sid,err:=hex.DecodeString(r.Session);if err!=nil||len(sid)!=32{return r,errEchoPolicy}
	var key [40]byte;copy(key[:32],sid);binary.BigEndian.PutUint64(key[32:],r.Count)
	t,ok:=s.echoEvidence[key]
	if !ok||hex.EncodeToString(t[:])!=r.Transcript{return r,errEchoPolicy}
	last,ok:=s.echoLast[r.Session]
	if !ok{last.previous=echoreceipt.Genesis()}
	if r.Count<=last.count||r.Previous!=last.previous{return r,errEchoPolicy}
	// A local signed LOCK is necessary, not sufficient to prove remote
	// confirmation. The session separately checks its retained agreed view.
	delete(s.echoEvidence,key)
	sk,err:=mldsa.NewPrivateKey(mldsa.MLDSA65(),s.identity.pqSeed);if err!=nil{return r,err}
	r.PQ,err=sk.Sign(nil,body,&mldsa.Options{Context:echoreceipt.V1Context});if err!=nil{return r,err}
	r.Ed=ed25519.Sign(s.identity.priv,body)
	fp,err:=echoreceipt.FingerprintFor(echoreceipt.V1Format,r);if err!=nil{return r,err}
	s.echoLast[r.Session]=echoChain{r.Count,fp}
	return r,nil
}

func serveEchoRequest(in io.Reader,out io.Writer,s *LockSigner,audit *SignerAudit)error{
	var h [2]byte
	if _,err:=io.ReadFull(in,h[:]);err!=nil{return err}
	n:=int(binary.BigEndian.Uint16(h[:]))
	if n==0||n>1024{return errEchoPolicy}
	data:=make([]byte,n)
	if _,err:=io.ReadFull(in,data);err!=nil{return err}
	var r echoreceipt.Receipt
	err:=json.Unmarshal(data,&r)
	canonical,_:=json.Marshal(r)
	if err!=nil||!bytes.Equal(canonical,data){err=errEchoPolicy}else{r,err=s.signEcho(r)}
	var response []byte
	if err==nil{response,err=echoreceipt.EncodeReceipt(r)}
	ok:=err==nil&&len(response)>0&&len(response)<=8192
	if audit!=nil{if e:=audit.RecordEcho(s.role,ok);e!=nil{return e}}
	status:=byte(0)
	if !ok{status=4;response=nil}
	frame:=binary.BigEndian.AppendUint16([]byte{status},uint16(len(response)))
	if err:=writeLockBytes(out,append(frame,response...));err!=nil{return err}
	if !ok{return errEchoPolicy}
	return nil
}

func(c *LockSignerClient) signReceipt(r echoreceipt.Receipt)(echoreceipt.Receipt,error){
	if !c.echoEnabled||r.Role!=echoRole(c.role){return r,errEchoPolicy}
	data,err:=json.Marshal(r);if err!=nil||len(data)>1024{return r,errEchoPolicy}
	var received echoreceipt.Receipt
	_,err=c.exchange(context.Background(),func()([]byte,error){
		frame:=binary.BigEndian.AppendUint16([]byte{echoRequestMarker},uint16(len(data)))
		if err:=writeLockBytes(c.in,append(frame,data...));err!=nil{return nil,err}
		var h [3]byte
		if _,err:=io.ReadFull(c.out,h[:]);err!=nil{return nil,err}
		n:=int(binary.BigEndian.Uint16(h[1:]))
		if h[0]!=0||n==0||n>8192{return nil,errEchoPolicy}
		b:=make([]byte,n);_,err:=io.ReadFull(c.out,b);return b,err
	},func(b []byte)bool{
		v,err:=echoreceipt.DecodeReceipt(b);if err!=nil{return false}
		body,err:=echoreceipt.BodyFor(echoreceipt.V1Format,v);if err!=nil{return false}
		want,err:=echoreceipt.BodyFor(echoreceipt.V1Format,r);if err!=nil||!bytes.Equal(body,want){return false}
		pk,err:=mldsa.NewPublicKey(mldsa.MLDSA65(),c.pq);if err!=nil{return false}
		if !ed25519.Verify(c.ed,body,v.Ed)||mldsa.Verify(pk,body,v.PQ,&mldsa.Options{Context:echoreceipt.V1Context})!=nil{return false}
		received=v;return true
	})
	return received,err
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
