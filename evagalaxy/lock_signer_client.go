// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

// LockSignerClient owns one child and serialises its typed confirmation requests.
// It holds public pins only. A failed exchange permanently retires the child;
// it never retries an uncertain confirmation or falls back to local signing.
type LockSignerClient struct {
	echoEnabled bool
	cmd      *exec.Cmd
	in, out  *os.File
	ed       ed25519.PublicKey
	pq       []byte
	role     fk1.Role
	budget   time.Duration
	gate     chan struct{}
	done     chan struct{}
	retired  chan struct{}
	stopOnce sync.Once
	calls,elapsedNS,maxNS atomic.Uint64
	waitErr  error // published by closing done
}

// StartLockSignerClient starts an explicitly selected local signer executable.
// Pins must be authenticated by the caller. This does not authenticate the
// executable, isolate its OS account or prove readiness before the first call.
func StartLockSignerClient(executable, key, unlock string, role fk1.Role, ed ed25519.PublicKey, pq []byte, budget time.Duration) (*LockSignerClient, error) {
	return StartAuditedLockSignerClient(executable, key, unlock, role, ed, pq, budget, "")
}

func StartAuditedLockSignerClient(executable, key, unlock string, role fk1.Role, ed ed25519.PublicKey, pq []byte, budget time.Duration, auditDir string) (*LockSignerClient, error) {
	return StartProtectedSignerClient(executable,key,unlock,false,role,ed,pq,budget,auditDir)
}

// StartProtectedSignerClient selects exactly one explicit storage mode.
func StartProtectedSignerClient(executable,key,secret string,passphrase bool,role fk1.Role,ed ed25519.PublicKey,pq []byte,budget time.Duration,auditDir string)(*LockSignerClient,error){
	return StartConsentSignerClient(executable,key,secret,passphrase,role,ed,pq,budget,auditDir,false)
}

func StartConsentSignerClient(executable,key,secret string,passphrase bool,role fk1.Role,ed ed25519.PublicKey,pq []byte,budget time.Duration,auditDir string,echo bool)(*LockSignerClient,error){
	if !filepath.IsAbs(executable) || !filepath.IsAbs(key) || !filepath.IsAbs(secret) || budget <= 0 || budget > 30*time.Second || len(ed) != ed25519.PublicKeySize || pqImpl == nil {
		return nil, ErrLockSignerUnavailable
	}
	if _, err := pqImpl.verifier(pq); err != nil {
		return nil, ErrLockSignerUnavailable
	}
	var name string
	switch role {
	case fk1.Client:
		name = "client"
	case fk1.Server:
		name = "server"
	default:
		return nil, ErrLockSignerRole
	}
	flag := "-unlock-key"
	if passphrase { flag = "-passphrase-file" }
	args := []string{"-key", key, flag, secret, "-role", name}
	if auditDir != "" { args = append(args, "-audit-dir", auditDir) }
	if echo{args=append(args,"-echo-consent")}
	child,err:=startLockSignerClient(exec.Command(executable,args...),role,ed,pq,budget)
	if err!=nil{return nil,err}
	child.echoEnabled=echo
	return child,nil
}

// Explicit pipe ownership permits Wait to run independently of reads, and
// permits cancellation to close the parent's handles even during an exchange.
func startLockSignerClient(cmd *exec.Cmd, role fk1.Role, ed ed25519.PublicKey, pq []byte, budget time.Duration) (*LockSignerClient, error) {
	childIn, parentIn, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	childOut, parentOut, err := os.Pipe()
	if err != nil {
		childIn.Close()
		parentIn.Close()
		return nil, err
	}
	cmd.Stdin, cmd.Stdout = childIn, parentOut
	err = cmd.Start()
	childIn.Close()
	parentOut.Close()
	if err != nil {
		parentIn.Close()
		childOut.Close()
		return nil, err
	}
	c := &LockSignerClient{cmd: cmd, in: parentIn, out: childOut, ed: append(ed25519.PublicKey(nil), ed...), pq: append([]byte(nil), pq...), role: role, budget: budget, gate: make(chan struct{}, 1), done: make(chan struct{}), retired: make(chan struct{})}
	c.gate <- struct{}{}
	go func() { c.waitErr = cmd.Wait(); close(c.done) }()
	return c, nil
}

func (c *LockSignerClient) retire() {
	c.stopOnce.Do(func() {
		close(c.retired)
		c.cmd.Process.Kill()
		c.in.Close()
		c.out.Close()
	})
}

// SignLock returns a verified signature or an error. A caller timing out
// before acquiring the gate sends nothing; an in-flight timeout retires the
// process because the confirmation outcome is uncertain.
func (c *LockSignerClient) SignLock(ctx context.Context, r LockRequest) ([]byte, error) {
	if r.Role != c.role {
		return nil, ErrLockSignerRole
	}
	return c.exchange(ctx,func()([]byte,error){return ExchangeLock(c.out,c.in,r)},func(sig []byte)bool{return VerifyLockSignature(c.ed,c.pq,r,sig)})
}

func (c *LockSignerClient) exchange(ctx context.Context, invoke func()([]byte,error), verify func([]byte)bool) ([]byte,error) {
	started:=time.Now()
	defer func(){n:=uint64(time.Since(started));c.calls.Add(1);c.elapsedNS.Add(n);for {old:=c.maxNS.Load();if n<=old||c.maxNS.CompareAndSwap(old,n){break}}}()
	ctx, cancel := context.WithTimeout(ctx, c.budget)
	defer cancel()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.retired:
		return nil, ErrLockSignerUnavailable
	case <-c.done:
		c.retire()
		return nil, ErrLockSignerUnavailable
	case <-c.gate:
	}
	defer func() { c.gate <- struct{}{} }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-c.retired:
		return nil, ErrLockSignerUnavailable
	case <-c.done:
		c.retire()
		return nil, ErrLockSignerUnavailable
	default:
	}
	type response struct {
		sig []byte
		err error
	}
	reply := make(chan response, 1)
	go func() { sig, err := invoke(); reply <- response{sig, err} }()
	select {
	case <-ctx.Done():
		c.retire()
		return nil, ctx.Err()
	case <-c.retired:
		return nil, ErrLockSignerUnavailable
	case v := <-reply:
		if err := ctx.Err(); err != nil {
			c.retire()
			return nil, err
		}
		if v.err != nil {
			if !errors.Is(v.err, ErrLockSignerConflict) && !errors.Is(v.err, ErrLockSignerRole) && !errors.Is(v.err, ErrLockSignerCapacity) && !errors.Is(v.err, ErrTurnSignerPolicy) {
				c.retire()
			}
			return nil, v.err
		}
		if !verify(v.sig) {
			c.retire()
			return nil, ErrLockSignerUnavailable
		}
		if err := ctx.Err(); err != nil {
			c.retire()
			return nil, err
		}
		return v.sig, nil
	}
}

// Close serialises with active requests, sends EOF and waits for child exit.
// On timeout it retires the child instead of leaving an unbounded wait.
func (c *LockSignerClient) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), c.budget)
	defer cancel()
	select {
	case <-c.done:
		c.retire()
		return c.waitErr
	case <-ctx.Done():
		c.retire()
		return ctx.Err()
	case <-c.gate:
	}
	defer func() { c.gate <- struct{}{} }()
	c.in.Close()
	select {
	case <-c.done:
		c.retire()
		return c.waitErr
	case <-ctx.Done():
		c.retire()
		return fmt.Errorf("signer shutdown: %w", ctx.Err())
	}
}

type SignerMetrics struct{
	Calls uint64
	MeanMilliseconds float64
	MaxMilliseconds float64
	ChildUserSeconds float64
	ChildSystemSeconds float64
	ChildExited bool
}
func(c *LockSignerClient) Metrics() SignerMetrics{
	n:=c.calls.Load()
	m:=SignerMetrics{Calls:n,MaxMilliseconds:float64(c.maxNS.Load())/1e6}
	if n>0{m.MeanMilliseconds=float64(c.elapsedNS.Load())/float64(n)/1e6}
	select{case <-c.done:
		if state:=c.cmd.ProcessState;state!=nil{
			m.ChildExited=true;m.ChildUserSeconds=state.UserTime().Seconds();m.ChildSystemSeconds=state.SystemTime().Seconds()
		}
	default:}
	return m
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
