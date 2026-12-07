//go:build go1.27

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import(
	"encoding/hex"
	"errors"

	"github.com/claytonralph/Eva-Galaxy-FK01/internal/echoframe"
	"github.com/claytonralph/Eva-Galaxy-FK01/internal/echoreceipt"
)

// EchoLedger is a single-session, single-writer receipt exchange. It is
// intentionally explicit and bounded by the existing ledger and history.
type EchoLedger struct{
	conn *Conn
	dir,role,previous string
	pins []echoreceipt.Pin
}

func NewEchoLedger(c *Conn,dir string)(*EchoLedger,error){
	if c==nil||!c.cfg.LockS||!c.cfg.EchoConsent||c.cfg.LockSigner==nil||!c.cfg.LockSigner.echoEnabled{return nil,ErrProfile}
	role:=echoRole(c.cfg.LockSigner.role)
	peerRole:="server";if role=="server"{peerRole="client"}
	pins:=[]echoreceipt.Pin{{Role:role,Ed:c.cfg.LockSigner.ed,PQ:c.cfg.LockSigner.pq},{Role:peerRole,Ed:c.cfg.Peer,PQ:c.cfg.PeerPQ}}
	if _,err:=echoreceipt.Review(pins,echoreceipt.Export{Format:echoreceipt.V1Format});err!=nil{return nil,err}
	if err:=echoreceipt.CreateLedger(dir);err!=nil{return nil,err}
	return &EchoLedger{c,dir,role,echoreceipt.Genesis(),pins},nil
}
func(l *EchoLedger) local(count uint64)(echoreceipt.Receipt,error){
	o,ok:=l.conn.EchoObservationAt(count)
	if !ok||count==0{return echoreceipt.Receipt{},errors.New("receipt checkpoint unavailable")}
	r:=echoreceipt.Receipt{Role:l.role,Count:count,Session:hex.EncodeToString(o.Session[:]),Transcript:hex.EncodeToString(o.Transcript[:]),Previous:l.previous}
	r,err:=l.conn.cfg.LockSigner.signReceipt(r)
	if err!=nil{return r,err}
	if err=echoreceipt.AppendReceiptFor(echoreceipt.V1Format,l.dir,l.pins,r);err!=nil{return r,err}
	l.previous,err=echoreceipt.FingerprintFor(echoreceipt.V1Format,r)
	return r,err
}
func(l *EchoLedger) send(r echoreceipt.Receipt)error{
	b,err:=echoreceipt.EncodeReceipt(r);if err!=nil{return err}
	frame,err:=echoframe.Encode(echoframe.Receipt,b);if err!=nil{return err}
	return l.conn.sendConfirmed(frame)
}
func(l *EchoLedger) receive()(echoreceipt.Receipt,error){
	m,err:=l.conn.recvConfirmed()
	if err!=nil{return echoreceipt.Receipt{},err}
	kind,b,err:=echoframe.Decode(m.Data)
	if err!=nil||kind!=echoframe.Receipt{return echoreceipt.Receipt{},ErrEchoFrame}
	r,err:=echoreceipt.DecodeReceipt(b)
	if err!=nil||r.Role==l.role{return r,ErrEchoFrame}
	o,ok:=l.conn.EchoObservationAt(r.Count)
	if !ok||r.Session!=hex.EncodeToString(o.Session[:]){return r,errors.New("peer checkpoint unavailable or different session")}
	if err:=echoreceipt.AppendReceiptFor(echoreceipt.V1Format,l.dir,l.pins,r);err!=nil{return r,err}
	return r,nil
}
func(l *EchoLedger) ClientCheckpoint(count uint64)error{
	if l.role!="client"{return ErrEchoFrame}
	local,err:=l.local(count);if err!=nil{return err}
	if err=l.send(local);err!=nil{return err}
	peer,err:=l.receive();if err!=nil{return err}
	if peer.Count!=local.Count||peer.Transcript!=local.Transcript{return errors.New("verified receipt views differ")}
	return nil
}
func(l *EchoLedger) ServerCheckpoint()error{
	if l.role!="server"{return ErrEchoFrame}
	peer,err:=l.receive();if err!=nil{return err}
	local,err:=l.local(peer.Count);if err!=nil{return err}
	if peer.Transcript!=local.Transcript{return errors.New("verified receipt views differ")}
	return l.send(local)
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
