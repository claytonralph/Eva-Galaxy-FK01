//go:build echo_observe_lab && go1.27

package evagalaxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/claytonralph/Eva-Galaxy-FK01/internal/echoreceipt"
	"os"
	"path/filepath"
	"time"
)

type localObservation struct {
	Count   uint64
	Session string
	Digest  string
}

func localSnapshot(c *Conn) localObservation {
	c.mu.Lock()
	defer c.mu.Unlock()
	count, sid, digest := c.sess.LabConfirmedObservation()
	return localObservation{count, hex.EncodeToString(sid[:]), hex.EncodeToString(digest[:])}
}
func localSign(role string, id *Identity, o localObservation, previous string) (echoreceipt.Receipt, error) {
	r := echoreceipt.Receipt{Role: role, Count: o.Count, Session: o.Session, Transcript: o.Digest, Previous: previous}
	b, err := echoreceipt.Body(r)
	if err != nil {
		return r, err
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), id.pqSeed)
	if err != nil {
		return r, err
	}
	r.PQ, err = sk.Sign(nil, b, &mldsa.Options{Context: echoreceipt.Context})
	if err != nil {
		return r, err
	}
	r.Ed = ed25519.Sign(id.priv, b)
	return r, nil
}

// RunLocalEcho is a bounded, opt-in loopback demonstration only. It never
// accepts user-supplied network addresses, keys or application records.
func RunLocalEcho(out string) error { return runLocalEcho(out, false, false) }

// RunLocalPeerEcho explicitly enables the fixed loopback receipt exchange.
func RunLocalPeerEcho(out string) error { return runLocalEcho(out, true, false) }

// RunLocalApexPeerEcho runs the fixed public receipt workload with the APEX opening.
func RunLocalApexPeerEcho(out string) error { return runLocalEcho(out, true, true) }

func runLocalEcho(out string, exchange, apex bool) error {
	if err := os.Mkdir(out, 0700); err != nil {
		return fmt.Errorf("new evidence directory required: %w", err)
	}
	serverID, err := GeneratePQIdentity()
	if err != nil {
		return err
	}
	clientID, err := GeneratePQIdentity()
	if err != nil {
		return err
	}
	pins := []echoreceipt.Pin{{Role: "client", Ed: clientID.Public(), PQ: clientID.PQPublic()}, {Role: "server", Ed: serverID.Public(), PQ: serverID.PQPublic()}}
	cfg := func(id, peer *Identity) Config {
		return Config{Identity: id, Peer: peer.Public(), PeerPQ: peer.PQPublic(), OpeningPQ: apex, TurnInterval: 30 * time.Second, LockTimeout: 2 * time.Second, MaxUnconfirmedAge: 40 * time.Second, ConfirmDelay: 30 * time.Millisecond, TickInterval: 10 * time.Millisecond}
	}
	ln, err := Listen("tcp", "127.0.0.1:0", cfg(serverID, clientID))
	if err != nil {
		return err
	}
	defer ln.Close()
	type accepted struct {
		conn *Conn
		err  error
	}
	a := make(chan accepted, 1)
	go func() { c, e := ln.Accept(); a <- accepted{c, e} }()
	client, err := Dial("tcp", ln.Addr().String(), cfg(clientID, serverID))
	if err != nil {
		return err
	}
	defer client.Close()
	var server *Conn
	select {
	case v := <-a:
		if v.err != nil {
			return v.err
		}
		server = v.conn
	case <-time.After(5 * time.Second):
		return fmt.Errorf("local accept timeout")
	}
	defer server.Close()
	expected := "eva-galaxy/0.2+mldsa65"
	if apex {
		expected = "eva-galaxy/0.2+mldsa65+apex-lab"
	}
	if client.Stats().Profile != expected || server.Stats().Profile != expected {
		return fmt.Errorf("unexpected laboratory profile")
	}
	if apex {
		for _, ep := range []*Conn{client, server} {
			cs := ep.tc.ConnectionState()
			if cs.NegotiatedProtocol != expected || len(cs.PeerCertificates) != 1 {
				return fmt.Errorf("unexpected APEX opening state")
			}
			crt := cs.PeerCertificates[0]
			pk, ok := crt.PublicKey.(*mldsa.PublicKey)
			if !ok || pk.Parameters() != mldsa.MLDSA65() || crt.SignatureAlgorithm != x509.MLDSA65 {
				return fmt.Errorf("unexpected APEX peer certificate")
			}
		}
		fmt.Println("APEX laboratory opening: both peer certificates ML-DSA-65; profile=" + expected)
	}
	// The coordinator serialises ordinary messages and receipt checkpoints.
	// Both endpoint views retain their own signed receipt and the decoded peer receipt.
	var receipts, clientView, serverView []echoreceipt.Receipt
	previousClient, previousServer := echoreceipt.Genesis(), echoreceipt.Genesis()
	var last uint64
	for i := 0; i < 8; i++ {
		sample := []byte(fmt.Sprintf("ordinary sample %d", i))
		if err := client.Send(sample); err != nil {
			return err
		}
		in, err := server.Recv()
		if err != nil {
			return err
		}
		if err = server.Send(in.Data); err != nil {
			return err
		}
		m, err := client.Recv()
		if err != nil {
			return err
		}
		if !bytes.Equal(m.Data, sample) {
			return fmt.Errorf("sample reply mismatch")
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			x, y := localSnapshot(client), localSnapshot(server)
			if x.Count == y.Count && x.Count > last {
				if x != y {
					return fmt.Errorf("local checkpoint mismatch")
				}
				r, e := localSign("client", clientID, x, previousClient)
				if e != nil {
					return e
				}
				s, e := localSign("server", serverID, y, previousServer)
				if e != nil {
					return e
				}
				previousClient, e = echoreceipt.Fingerprint(r)
				if e != nil {
					return e
				}
				previousServer, e = echoreceipt.Fingerprint(s)
				if e != nil {
					return e
				}
				if exchange {
					fromClient, e := localTransferReceipt(client, server, r)
					if e != nil {
						return e
					}
					fromServer, e := localTransferReceipt(server, client, s)
					if e != nil {
						return e
					}
					clientView = append(clientView, r, fromServer)
					serverView = append(serverView, fromClient, s)
					for _, view := range [][]echoreceipt.Receipt{clientView, serverView} {
						report, e := echoreceipt.Review(pins, echoreceipt.Export{Format: echoreceipt.Format, Receipts: view})
						if e != nil {
							return e
						}
						if report.Agreement != i+1 || report.Incomplete != 0 || report.Conflict != 0 {
							return fmt.Errorf("local peer receipt disagreement")
						}
					}
				}
				receipts = append(receipts, r, s)
				last = x.Count
				fmt.Printf("sample %d: matching confirmed count %d\n", i+1, last)
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("no aligned checkpoint")
			}
			time.Sleep(time.Millisecond)
		}
	}
	items := []struct {
		name  string
		value any
	}{{"trusted-sample-pins.json", pins}, {"epoch-receipts.json", echoreceipt.Export{Format: echoreceipt.Format, Receipts: receipts}}}
	if exchange {
		items[1].value = echoreceipt.Export{Format: echoreceipt.Format, Receipts: clientView}
		items = append(items, struct {
			name  string
			value any
		}{"server-epoch-receipts.json", echoreceipt.Export{Format: echoreceipt.Format, Receipts: serverView}})
	}
	for _, item := range items {
		b, e := json.MarshalIndent(item.value, "", "  ")
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(out, item.name), append(b, '\n'), 0600); e != nil {
			return e
		}
	}
	fmt.Printf("records=8 checkpoint_pairs=%d signatures=%d (verification separate)\n", len(receipts)/2, len(receipts)*2)
	if exchange {
		fmt.Println("local receipt messages exchanged=16; both endpoint views verified")
	}
	return nil
}

// Transfer one fixed demonstration receipt as an ordinary confirmed application message.
// This is not a negotiated network receipt protocol.
func localTransferReceipt(sender, receiver *Conn, sent echoreceipt.Receipt) (echoreceipt.Receipt, error) {
	var received echoreceipt.Receipt
	b, err := json.Marshal(sent)
	if err != nil {
		return received, err
	}
	if err = sender.Send(b); err != nil {
		return received, err
	}
	m, err := receiver.Recv()
	if err != nil {
		return received, err
	}
	if !bytes.Equal(m.Data, b) {
		return received, fmt.Errorf("local receipt transfer mismatch")
	}
	if err = json.Unmarshal(m.Data, &received); err != nil {
		return received, err
	}
	return received, nil
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
