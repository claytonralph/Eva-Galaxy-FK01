//go:build !go1.27

// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import "io"

const echoRequestMarker byte=253
func(s *LockSigner) EnableEchoReceipts()error{return ErrNoPQ}
func(s *LockSigner) rememberEchoSignLocked(_ LockRequest){}
func serveEchoRequest(_ io.Reader,_ io.Writer,_ *LockSigner,_ *SignerAudit)error{return ErrNoPQ}
type EchoLedger struct{}
func NewEchoLedger(_ *Conn,_ string)(*EchoLedger,error){return nil,ErrNoPQ}
func(l *EchoLedger) ClientCheckpoint(_ uint64)error{return ErrNoPQ}
func(l *EchoLedger) ServerCheckpoint()error{return ErrNoPQ}
