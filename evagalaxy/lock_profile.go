// SPDX-License-Identifier: Apache-2.0
package evagalaxy

import (
	"bytes"
	"fmt"

	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

const lockSProfile = "eva-galaxy/0.3+lock-s"

func (c Config) lockProfile() string {
	p:=lockSProfile
	if c.OpeningPQ {p+="+mldsa65+apex"}
	if c.EchoConsent {p+="+echo-r"}
	return p
}

func (c Config) validateLockProfile() error {
	if !c.LockS {
		if c.LockSigner != nil {
			return fmt.Errorf("%w: signer supplied without explicit LockS", ErrProfile)
		}
		return nil
	}
	if c.LockSigner == nil || len(c.PeerPQ) != 1952 || len(c.LockSigner.ed) != 32 || len(c.LockSigner.pq) != 1952 || pqImpl == nil {
		return fmt.Errorf("%w: LOCK-S requires composite pins and a signer", ErrProfile)
	}
	if c.EchoConsent!=c.LockSigner.echoEnabled{
		return fmt.Errorf("%w: signer and application receipt consent differ",ErrProfile)
	}
	if c.Identity != nil && (!bytes.Equal(c.LockSigner.ed, c.Identity.Public()) || !bytes.Equal(c.LockSigner.pq, c.Identity.PQPublic())) {
		return fmt.Errorf("%w: signer public pins differ from endpoint identity", ErrProfile)
	}
	if c.LockSigner.budget >= c.LockTimeout {
		return fmt.Errorf("%w: signer deadline must be shorter than LOCK timeout", ErrProfile)
	}
	return nil
}

func (c Config) lockCallbacks(role fk1.Role) (func(fk1.LockConfirmation) ([]byte, error), func(fk1.LockConfirmation, []byte) bool, error) {
	if !c.LockS {
		return nil, nil, nil
	}
	if c.LockSigner == nil || c.LockSigner.role != role {
		return nil, nil, ErrLockSignerRole
	}
	select {
	case <-c.LockSigner.done:
		return nil, nil, ErrLockSignerUnavailable
	case <-c.LockSigner.retired:
		return nil, nil, ErrLockSignerUnavailable
	default:
	}
	return c.LockSigner.SignConfirmation, ConfirmationVerifier(c.Peer, c.PeerPQ), nil
}

func (c Config) exporterLabels() (string, string) {
	if c.LockS {
		return "EXPORTER-Eva-Galaxy v0.3 LOCK-S secret", "EXPORTER-Eva-Galaxy v0.3 LOCK-S session-id"
	}
	return exporterSecret, exporterSID
}

func (c *Conn) releaseEpochLocked(epoch uint64) bool {
	if c.cfg.LockS {
		return epoch < c.sess.AuthenticatedEpochs()
	}
	return c.sess.IsConfirmed(epoch)
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
