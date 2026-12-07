// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"context"
	"time"
)

// ApplicationStatus describes local observations, not remote application
// processing or mutual knowledge. Counts include optional application framing.
type ApplicationStatus struct{
	PendingRecvBytes uint64
	ReadyRecvBytes uint64
	DiscardedRecvBytes uint64
	SentBytes uint64
	PeerAgreedSentBytes uint64
	UnresolvedSentBytes uint64
	Authenticated bool
}

func(c *Conn) applicationStatusLocked()ApplicationStatus{
	s:=ApplicationStatus{SentBytes:c.sentBytes,DiscardedRecvBytes:c.discardedRecvBytes,Authenticated:c.cfg.LockS}
	for _,m:=range c.pending{s.PendingRecvBytes+=uint64(len(m.Data))}
	for _,m:=range c.ready{s.ReadyRecvBytes+=uint64(len(m.Data))}
	if c.cfg.LockS {
		n:=c.sess.AuthenticatedEpochs()
		for _,e:=range c.sentUnconf{if e.epoch>=n{s.UnresolvedSentBytes+=uint64(e.n)}}
		s.PeerAgreedSentBytes=s.SentBytes-s.UnresolvedSentBytes
	}else{s.UnresolvedSentBytes=s.SentBytes}
	return s
}

func(c *Conn) ApplicationStatus()ApplicationStatus{
	c.mu.Lock();defer c.mu.Unlock()
	return c.applicationStatusLocked()
}

// CloseGraceful requests a final authenticated turn when locally observed
// data remains unresolved. The ordinary Close method remains the immediate
// abort/cancel path. Success reports local completion only.
func(c *Conn) CloseGraceful(ctx context.Context)(ApplicationStatus,error){
	c.mu.Lock()
	if !c.cfg.LockS{c.mu.Unlock();return c.ApplicationStatus(),ErrProfile}
	c.closing=true
	c.cond.Broadcast()
	c.mu.Unlock()
	t:=time.NewTicker(c.cfg.TickInterval);defer t.Stop()
	for{
		c.mu.Lock()
		s:=c.applicationStatusLocked()
		if c.err!=nil{
			err:=c.err;c.mu.Unlock();c.waitWriter(2*time.Second)
			return c.ApplicationStatus(),err
		}
		if s.UnresolvedSentBytes==0&&s.PendingRecvBytes==0{
			c.sess.Close();c.err=ErrClosed;c.dropPendingLocked();c.cond.Broadcast()
			c.mu.Unlock();c.waitWriter(2*time.Second)
			return c.ApplicationStatus(),nil
		}
		if err:=ctx.Err();err!=nil{
			c.mu.Unlock();c.Close();return c.ApplicationStatus(),err
		}
		c.startTurnLocked()
		c.mu.Unlock()
		select{
		case <-ctx.Done():
			c.Close();return c.ApplicationStatus(),ctx.Err()
		case <-t.C:
		}
	}
}
