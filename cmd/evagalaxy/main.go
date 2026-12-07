// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Umbra Novus Labs

// Command evagalaxy is the Eva-Galaxy v0.2 command-line tool.
//
//	evagalaxy keygen -name alice
//	evagalaxy server -listen :7443 -key server.key -peer client.pub
//	evagalaxy client -connect host:7443 -key client.key -peer server.pub
//	evagalaxy demo
package main

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
)

const banner = "Eva-Galaxy v%s · FK-1 continuous rekeying over hybrid post-quantum TLS 1.3 · RESEARCH PROTOTYPE, not reviewed\n"

var localEchoCommand func([]string)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "storage-keygen":
		storageKeygen(os.Args[2:])
	case "keygen":
		keygen(os.Args[2:])
	case "identity-check":
		identityCheck(os.Args[2:])
	case "server":
		server(os.Args[2:])
	case "client":
		client(os.Args[2:])
	case "demo":
		demo(os.Args[2:])
	case "echo-local":
		if localEchoCommand == nil {
			usage()
		}
		localEchoCommand(os.Args[2:])
	case "version":
		if err := writeVersion(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, banner, evagalaxy.Version)
	fmt.Fprint(os.Stderr, `
Usage:
  evagalaxy storage-keygen -out PATH              create a separate random storage key
  evagalaxy keygen -name NAME [-pq] [-unlock-key PATH]                 write NAME.key (private) and NAME.pub
  evagalaxy identity-check -name NAME [-unlock-key PATH] check local key pair; print public fingerprints
  evagalaxy server -listen ADDR -key K -peer P [-apex] [-unlock-key PATH] [-sessions N] accept a pinned peer; echo legacy-confirmed messages
  evagalaxy client -connect ADDR -key K -peer P [-apex] [-unlock-key PATH] send stdin lines; print legacy-confirmed replies
  evagalaxy demo [-pq] [-apex]                      run server and client in one process
  evagalaxy version [-json]
`)
	if localEchoCommand != nil {
		fmt.Fprintln(os.Stderr, "  evagalaxy echo-local -out NEW_DIRECTORY    opt-in local ECHO-R laboratory")
	}
	os.Exit(2)
}

func timing(fs *flag.FlagSet) (turn, lock, age *time.Duration) {
	turn = fs.Duration("turn", 30*time.Second, "scheduled rekey interval")
	lock = fs.Duration("lock-timeout", 10*time.Second, "turn completion timeout")
	age = fs.Duration("max-age", 60*time.Second, "maximum unconfirmed epoch age")
	return
}

func storageKeygen(args []string) {
	fs := flag.NewFlagSet("storage-keygen", flag.ExitOnError)
	out := fs.String("out", "", "new separate storage key path")
	fs.Parse(args)
	if *out == "" || fs.NArg() != 0 {
		log.Fatal("storage-keygen: -out required")
	}
	if err := evagalaxy.GenerateStorageKey(*out); err != nil {
		log.Fatal(err)
	}
	fmt.Println("storage key created; keep it separate from encrypted identities")
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	name := fs.String("name", "", "file name prefix")
	unlock := fs.String("unlock-key", "", "separate storage key file; enable encrypted identity")
	pq := fs.Bool("pq", false, "also create an ML-DSA-65 key (composite turn signatures; needs a Go 1.27 build)")
	fs.Parse(args)
	if *name == "" || fs.NArg() != 0 {
		log.Fatal("keygen: -name is required; no positional arguments")
	}
	gen := evagalaxy.GenerateIdentity
	if *pq {
		gen = evagalaxy.GeneratePQIdentity
	}
	id, err := gen()
	if err != nil {
		log.Fatal(err)
	}
	if *unlock != "" {
		err = id.SaveProtectedNew(*name+".key", *name+".pub", *unlock)
	} else {
		err = id.SaveNew(*name+".key", *name+".pub")
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote %s.key (keep secret) and %s.pub (give to your peer)\nfingerprint %s\n", *name, *name, evagalaxy.Fingerprint(id.Public()))
	fmt.Printf("Ed25519 public key SHA-256 %x\n", sha256.Sum256(id.Public()))
	if *pq {
		fmt.Printf("ML-DSA-65 public key SHA-256 %x\n", sha256.Sum256(id.PQPublic()))
		fmt.Printf("includes an %s key: turns will be signed with %s + Ed25519\n", evagalaxy.PQScheme(), evagalaxy.PQScheme())
	}
}

func loadCfg(keyPath, peerPath, unlockPath string, turn, lock, age time.Duration, openingPQ bool) evagalaxy.Config {
	var id *evagalaxy.Identity
	var err error
	if unlockPath != "" {
		id, err = evagalaxy.LoadProtectedIdentity(keyPath, unlockPath)
	} else {
		id, err = evagalaxy.LoadIdentity(keyPath)
	}
	if err != nil {
		log.Fatal(err)
	}
	peer, peerPQ, err := evagalaxy.LoadPeerKeys(peerPath)
	if err != nil {
		log.Fatal(err)
	}
	if openingPQ && (len(id.PQPublic()) != 1952 || len(peerPQ) != 1952) {
		log.Fatal("APEX requires local and pinned peer ML-DSA-65 identities; generate with keygen -pq")
	}
	mode := "Ed25519 turn signatures"
	if peerPQ != nil {
		mode = evagalaxy.PQScheme() + "+Ed25519 composite turn signatures"
	}
	fmt.Printf("identity %s · pinned peer %s · %s\n", evagalaxy.Fingerprint(id.Public()), evagalaxy.Fingerprint(peer), mode)
	if openingPQ {
		fmt.Printf("APEX experimental opening: ML-DSA-65 TLS authentication\nlocal ML-DSA-65 pin SHA-256 %x\npeer ML-DSA-65 pin SHA-256 %x\n", sha256.Sum256(id.PQPublic()), sha256.Sum256(peerPQ))
	}
	return evagalaxy.Config{Identity: id, Peer: peer, PeerPQ: peerPQ, OpeningPQ: openingPQ, TurnInterval: turn, LockTimeout: lock, MaxUnconfirmedAge: age}
}

func describe(err error) string {
	if strings.Contains(err.Error(), "tls: bad certificate") {
		return "the peer rejected our identity: it does not pin this key"
	}
	var ae *evagalaxy.AbortError
	if errors.As(err, &ae) {
		if ae.Evidence() {
			return "ALERT: " + ae.Error() + " — protocol-reported anomaly; attribution not established; unconfirmed data discarded"
		}
		return ae.Error() + " — no evidence of attack (may be network loss); unconfirmed data discarded"
	}
	return err.Error()
}

func server(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	addr := fs.String("listen", ":7443", "listen address")
	limit := fs.Int("sessions", 0, "exit after N accepted sessions have ended (0: continuous)")
	key := fs.String("key", "server.key", "own private key")
	unlock := fs.String("unlock-key", "", "separate storage key file for protected identity")
	peer := fs.String("peer", "client.pub", "pinned client public key")
	turn, lock, age := timing(fs)
	apex := fs.Bool("apex", false, "explicit experimental ML-DSA-65 TLS opening; requires PQ identities")
	fs.Parse(args)
	if *limit < 0 || fs.NArg() != 0 {
		log.Fatal("server: -sessions must be nonnegative; no positional arguments")
	}
	fmt.Printf(banner, evagalaxy.Version)
	cfg := loadCfg(*key, *peer, *unlock, *turn, *lock, *age, *apex)
	ln, err := evagalaxy.Listen("tcp", *addr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	fmt.Printf("listening on %s (TLS 1.3, X25519MLKEM768 only)\n", ln.Addr())
	var active sync.WaitGroup
	accepted := 0
	acceptBackoff := time.Duration(0)
	for *limit == 0 || accepted < *limit {
		c, err := ln.Accept()
		if err != nil {
			fmt.Println("rejected connection:", err)
			delay, retry := nextAcceptBackoff(err, acceptBackoff)
			if !retry {
				break
			}
			acceptBackoff = delay
			time.Sleep(delay)
			continue
		}
		acceptBackoff = 0
		accepted++
		active.Add(1)
		go func(c *evagalaxy.Conn) {
			defer active.Done()
			defer c.Close()
			fmt.Printf("[%s] connected; FK-1 epoch 0 bound to the TLS exporter; profile=%s\n", c.RemoteAddr(), c.Stats().Profile)
			for {
				m, err := c.Recv()
				if err != nil {
					fmt.Printf("[%s] ended: %s\n", c.RemoteAddr(), describe(err))
					return
				}
				st := c.Stats()
				fmt.Printf("[%s] legacy-confirmed (epoch %d, %d locally confirmed epochs): %s\n", c.RemoteAddr(), m.Epoch, st.ConfirmedEpochs, m.Data)
				if err := c.Send(append([]byte("echo: "), m.Data...)); err != nil {
					fmt.Printf("[%s] send failed: %s\n", c.RemoteAddr(), describe(err))
					return
				}
			}
		}(c)
	}
	ln.Close()
	active.Wait()
	fmt.Printf("server outcome: accepted=%d sessions_ended=%d\n", accepted, accepted)
}

func client(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	addr := fs.String("connect", "127.0.0.1:7443", "server address")
	key := fs.String("key", "client.key", "own private key")
	unlock := fs.String("unlock-key", "", "separate storage key file for protected identity")
	peer := fs.String("peer", "server.pub", "pinned server public key")
	turn, lock, age := timing(fs)
	apex := fs.Bool("apex", false, "explicit experimental ML-DSA-65 TLS opening; requires PQ identities")
	fs.Parse(args)
	fmt.Printf(banner, evagalaxy.Version)
	c, err := evagalaxy.Dial("tcp", *addr, loadCfg(*key, *peer, *unlock, *turn, *lock, *age, *apex))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("negotiated profile=%s\n", c.Stats().Profile)
	fmt.Println("connected. Legacy v0.2 MAC confirmation only; not LOCK-S agreement. /rekey, /stats, /quit.")
	if err := runClientIO(c, os.Stdin, os.Stdout, 10*time.Second); err != nil {
		log.Fatal("client: ", err)
	}
}

func demo(args []string) {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	n := fs.Int("n", 12, "messages to exchange")
	pq := fs.Bool("pq", false, "use real ML-DSA-65 + Ed25519 turn signatures")
	apex := fs.Bool("apex", false, "experimental native ML-DSA-65 TLS opening; implies -pq")
	fs.Parse(args)
	if *n < 1 || *n > 100 {
		log.Fatal("demo: choose 1 to 100 sample messages")
	}
	fmt.Printf(banner, evagalaxy.Version)
	gen := evagalaxy.GenerateIdentity
	if *pq || *apex {
		gen = evagalaxy.GeneratePQIdentity
	}
	srvID, err := gen()
	if err != nil {
		log.Fatal(err)
	}
	cliID, err := gen()
	if err != nil {
		log.Fatal(err)
	}
	fast := func(id *evagalaxy.Identity, peer *evagalaxy.Identity) evagalaxy.Config {
		return evagalaxy.Config{Identity: id, Peer: peer.Public(), PeerPQ: peer.PQPublic(), OpeningPQ: *apex, TurnInterval: 400 * time.Millisecond,
			LockTimeout: 2 * time.Second, MaxUnconfirmedAge: 5 * time.Second, ConfirmDelay: 30 * time.Millisecond}
	}
	fmt.Printf("server Ed25519 identity %s\nclient Ed25519 identity %s\n", evagalaxy.Fingerprint(srvID.Public()), evagalaxy.Fingerprint(cliID.Public()))
	if *apex {
		fmt.Printf("server ML-DSA-65 pin SHA-256 %x\nclient ML-DSA-65 pin SHA-256 %x\n", sha256.Sum256(srvID.PQPublic()), sha256.Sum256(cliID.PQPublic()))
	}
	ln, err := evagalaxy.Listen("tcp", "127.0.0.1:0", fast(srvID, cliID))
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for {
			m, err := c.Recv()
			if err != nil {
				return
			}
			c.Send(append([]byte("echo: "), m.Data...))
		}
	}()
	start := time.Now()
	c, err := evagalaxy.Dial("tcp", ln.Addr().String(), fast(cliID, srvID))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("handshake: TLS 1.3 + X25519MLKEM768 (hybrid post-quantum), both identities pinned, %v\n\n", time.Since(start).Round(time.Millisecond))
	fmt.Printf("Negotiated profile: %s\n", c.Stats().Profile)
	if *apex {
		fmt.Println("APEX laboratory: native ML-DSA-65 certificate authentication at TLS opening; composite turn signatures retained.")
	}
	fmt.Printf("%-4s %-28s %-7s %-10s %s\n", "#", "reply (released only when confirmed)", "epoch", "confirmed", "turns")
	for i := 0; i < *n; i++ {
		if err := c.Send([]byte(fmt.Sprintf("message %d", i))); err != nil {
			log.Fatal(describe(err))
		}
		m, err := c.Recv()
		if err != nil {
			log.Fatal(describe(err))
		}
		if string(m.Data) != fmt.Sprintf("echo: message %d", i) {
			log.Fatal("demo: sample reply mismatch")
		}
		st := c.Stats()
		fmt.Printf("%-4d %-28s %-7d %-10d %d\n", i, m.Data, m.Epoch, st.ConfirmedEpochs, st.TurnsStarted)
		if i%4 == 3 {
			time.Sleep(450 * time.Millisecond) // a scheduled rekey happens here
		}
	}
	st := c.Stats()
	c.Close()
	fmt.Printf("\n%d messages, %d epochs confirmed, %d turns started by this side, %v total.\n", *n, st.ConfirmedEpochs, st.TurnsStarted, time.Since(start).Round(time.Millisecond))
	fmt.Println("Each turn: ML-KEM-768 from BOTH sides + X25519, nested key schedule, signed by both identities,")
	fmt.Println("two-sided lock over every record of the closed epoch.")
	if !evagalaxy.PQAvailable() {
		fmt.Println("(This build has no crypto/mldsa: turn signatures are Ed25519. Build with Go 1.27+ and use keygen -pq.)")
	}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
