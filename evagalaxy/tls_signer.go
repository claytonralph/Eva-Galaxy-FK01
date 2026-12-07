// SPDX-License-Identifier: Apache-2.0
//go:build go1.27

package evagalaxy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

const (
	tlsRequestMarker byte = 254
	tlsCertificateOp byte = 1
	tlsVerifyOp byte = 2
	tlsEd byte = 1
	tlsPQ byte = 2
	maxTLSReply = 8192
)

var errTLSIdentity = errors.New("protected TLS identity: unavailable or outside policy")

func checkTLSVerify(role fk1.Role, msg []byte) bool {
	var name string
	switch role {
	case fk1.Client: name = "TLS 1.3, client CertificateVerify"
	case fk1.Server: name = "TLS 1.3, server CertificateVerify"
	default: return false
	}
	prefix := append(bytes.Repeat([]byte{32},64),[]byte(name)...)
	prefix = append(prefix,0)
	return bytes.HasPrefix(msg,prefix) && (len(msg)==len(prefix)+32 || len(msg)==len(prefix)+48)
}

func (s *LockSigner) tlsDecision(op,kind byte,msg []byte) ([]byte,error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.identity == nil || (kind != tlsEd && kind != tlsPQ) { return nil,errTLSIdentity }
	now := time.Now()
	if s.turnWindow.IsZero() || now.Sub(s.turnWindow)>=time.Second { s.turnWindow,s.turnDecisions=now,0 }
	if s.turnDecisions>=maxTurnDecisionsPerSecond { return nil,errTLSIdentity }
	s.turnDecisions++
	if op == tlsCertificateOp && len(msg)==0 {
		if kind==tlsEd {
			cert,err:=s.identity.certificate()
			if err!=nil{return nil,err}
			return cert.Certificate[0],nil
		}
		if apexTLSConfig==nil{return nil,errTLSIdentity}
		cfg,err:=apexTLSConfig(Config{Identity:s.identity,PeerPQ:s.identity.PQPublic()},s.role==fk1.Server)
		if err!=nil{return nil,err}
		return cfg.Certificates[0].Certificate[0],nil
	}
	if op != tlsVerifyOp || !checkTLSVerify(s.role,msg) {return nil,errTLSIdentity}
	if kind==tlsEd {return ed25519.Sign(s.identity.priv,msg),nil}
	sk,err:=mldsa.NewPrivateKey(mldsa.MLDSA65(),s.identity.pqSeed)
	if err!=nil{return nil,err}
	return sk.Sign(nil,msg,&mldsa.Options{})
}

func serveTLSRequest(in io.Reader,out io.Writer,s *LockSigner,audit *SignerAudit) error {
	var h [4]byte
	if _,err:=io.ReadFull(in,h[:]);err!=nil{return err}
	n:=int(binary.BigEndian.Uint16(h[2:]))
	if n>256{return errTLSIdentity}
	msg:=make([]byte,n)
	if _,err:=io.ReadFull(in,msg);err!=nil{return err}
	result,err:=s.tlsDecision(h[0],h[1],msg)
	ok:=err==nil&&len(result)>0&&len(result)<=maxTLSReply
	family:="tls-invalid"
	if h[0]==tlsCertificateOp {family="tls-certificate"}
	if h[0]==tlsVerifyOp {family="tls-verify"}
	if audit!=nil {if err:=audit.RecordTLS(family,s.role,ok);err!=nil{return err}}
	status:=byte(0)
	if !ok {status=4;result=nil}
	frame:=binary.BigEndian.AppendUint16([]byte{status},uint16(len(result)))
	if err:=writeLockBytes(out,append(frame,result...));err!=nil{return err}
	if !ok{return errTLSIdentity}
	return nil
}

func (c *LockSignerClient) tlsExchange(op,kind byte,msg []byte,verify func([]byte)bool)([]byte,error){
	if len(msg)>256{return nil,errTLSIdentity}
	return c.exchange(context.Background(),func()([]byte,error){
		frame:=binary.BigEndian.AppendUint16([]byte{tlsRequestMarker,op,kind},uint16(len(msg)))
		if err:=writeLockBytes(c.in,append(frame,msg...));err!=nil{return nil,err}
		var h [3]byte
		if _,err:=io.ReadFull(c.out,h[:]);err!=nil{return nil,err}
		n:=int(binary.BigEndian.Uint16(h[1:]))
		if h[0]!=0||n==0||n>maxTLSReply{return nil,errTLSIdentity}
		result:=make([]byte,n)
		_,err:=io.ReadFull(c.out,result)
		return result,err
	},verify)
}

func checkPinnedCertificate(cert *x509.Certificate,kind byte,ed,pq []byte)bool{
	if cert==nil||time.Now().Before(cert.NotBefore)||time.Now().After(cert.NotAfter){return false}
	if kind==tlsEd {
		pub,ok:=cert.PublicKey.(ed25519.PublicKey)
		if !ok||!bytes.Equal(pub,ed)||cert.SignatureAlgorithm!=x509.PureEd25519{return false}
	} else {
		pub,ok:=cert.PublicKey.(*mldsa.PublicKey)
		if !ok||pub.Parameters()!=mldsa.MLDSA65()||!bytes.Equal(pub.Bytes(),pq)||cert.SignatureAlgorithm!=x509.MLDSA65{return false}
	}
	return cert.CheckSignature(cert.SignatureAlgorithm,cert.RawTBSCertificate,cert.Signature)==nil
}

type remoteTLSIdentity struct {
	client *LockSignerClient
	kind byte
	cert *x509.Certificate
}

func (s *remoteTLSIdentity) Public() crypto.PublicKey{return s.cert.PublicKey}
func (s *remoteTLSIdentity) Sign(_ io.Reader,msg []byte,opts crypto.SignerOpts)([]byte,error){
	if opts!=nil&&opts.HashFunc()!=0{return nil,errTLSIdentity}
	if o,ok:=opts.(*mldsa.Options);ok&&o.Context!=""{return nil,errTLSIdentity}
	if !checkTLSVerify(s.client.role,msg){return nil,errTLSIdentity}
	return s.client.tlsExchange(tlsVerifyOp,s.kind,msg,func(sig []byte)bool{
		return s.cert.CheckSignature(s.cert.SignatureAlgorithm,msg,sig)==nil
	})
}

func protectedTLSConfig(c Config,server bool)(*tls.Config,error){
	role:=fk1.Client
	if server{role=fk1.Server}
	if c.LockSigner==nil||c.LockSigner.role!=role{return nil,ErrLockSignerRole}
	kind:=tlsEd
	scheme:=tls.Ed25519
	if c.OpeningPQ{kind=tlsPQ;scheme=tls.MLDSA65}
	var cert *x509.Certificate
	der,err:=c.LockSigner.tlsExchange(tlsCertificateOp,kind,nil,func(b []byte)bool{
		parsed,err:=x509.ParseCertificate(b)
		if err!=nil||!checkPinnedCertificate(parsed,kind,c.LockSigner.ed,c.LockSigner.pq){return false}
		cert=parsed
		return true
	})
	if err!=nil{return nil,err}
	peerEd,peerPQ:=bytes.Clone(c.Peer),bytes.Clone(c.PeerPQ)
	cfg:=&tls.Config{
		MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,
		CurvePreferences:[]tls.CurveID{tls.X25519MLKEM768},
		Certificates:[]tls.Certificate{{Certificate:[][]byte{der},PrivateKey:&remoteTLSIdentity{c.LockSigner,kind,cert},Leaf:cert,SupportedSignatureAlgorithms:[]tls.SignatureScheme{scheme}}},
		InsecureSkipVerify:true,SessionTicketsDisabled:true,NextProtos:[]string{c.alpn()},
		VerifyConnection:func(cs tls.ConnectionState)error{
			if len(cs.PeerCertificates)!=1||!checkPinnedCertificate(cs.PeerCertificates[0],kind,peerEd,peerPQ){return ErrPeerMismatch}
			return nil
		},
	}
	if server{cfg.ClientAuth=tls.RequireAnyClientCert}
	return cfg,nil
}

// CheckReady requests a fresh pinned certificate before opening a network
// listener or connection. It confirms the child can load the expected
// identity; it is not an attestation of OS isolation or executable integrity.
func (c *LockSignerClient) CheckReady(apex bool) error {
	for _,pq:=range []bool{false,true}{
		_,err:=protectedTLSConfig(Config{LockS:true,LockSigner:c,OpeningPQ:pq,Peer:c.ed,PeerPQ:c.pq},c.role==fk1.Server)
		if err!=nil{return err}
	}
	return nil
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
