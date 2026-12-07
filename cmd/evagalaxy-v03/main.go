// SPDX-License-Identifier: Apache-2.0
// Command evagalaxy-v03 is the experimental standalone LOCK-S application.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy"
	"github.com/claytonralph/Eva-Galaxy-FK01/fk1"
)

const version = "EVA-GALAXY v0.3.0 EXPERIMENTAL"
// colocatedWarning is printed when the default storage.key beside identity.key
// is used: at-rest encryption then adds no protection against a reader of the
// identity directory. Behaviour is unchanged; this only makes the risk visible.
const colocatedWarning = "WARNING: using storage.key in the identity directory; at-rest encryption gives no protection against anyone who can read that directory. Prefer -passphrase-file with a separately stored secret (16-1024 bytes)."
const disclaimer = "Research prototype; not independently reviewed. No sensitive data. Long-term signing delegated to a local child; OS isolation unverified."

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "evagalaxy-v03:", err)
		stop()
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 { return usage() }
	switch args[0] {
	case "version":
		if len(args) != 1 { return usage() }
		fmt.Fprintln(out, version)
		fmt.Fprintln(out, disclaimer)
		return nil
	case "keygen":
		return keygen(ctx, args[1:], out)
	case "identity-check", "rewrap":
		return identityLifecycle(ctx,args[0],args[1:],out)
	case "server":
		return endpoint(ctx, args[1:], true, in, out)
	case "client":
		return endpoint(ctx, args[1:], false, in, out)
	default:
		return usage()
	}
}

func usage() error {
	return errors.New("usage: evagalaxy-v03 version | keygen -dir NEW_DIR | identity-check -dir DIR | rewrap -dir DIR -out NEW_DIR | server -profile lock-s|lock-s-apex -identity DIR -peer FILE | client -profile lock-s|lock-s-apex -identity DIR -peer FILE; use command -h for flags")
}

func signerPath(explicit string) (string, error) {
	if explicit != "" { return filepath.Abs(explicit) }
	self, err := os.Executable()
	if err != nil { return "", err }
	name := "eva-signerd"
	if runtime.GOOS == "windows" { name += ".exe" }
	return filepath.Abs(filepath.Join(filepath.Dir(self), name))
}

func keygen(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	dir := fs.String("dir", "", "new identity directory")
	signer := fs.String("signer", "", "trusted signer executable")
	unlock := fs.String("unlock-key", "", "optional new external storage-key path")
	passphrase:=fs.String("passphrase-file","","existing separately protected passphrase file")
	if err := fs.Parse(args); err != nil { return err }
	if *dir == "" || fs.NArg() != 0 || (*unlock!=""&&*passphrase!="") { return usage() }
	if *unlock=="" && *passphrase=="" { fmt.Fprintln(os.Stderr, colocatedWarning) }
	exe, err := signerPath(*signer)
	if err != nil { return err }
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args = []string{"keygen", "-dir", *dir}
	if *unlock != "" { args = append(args, "-unlock-key", *unlock) }
	if *passphrase!=""{args=append(args,"-passphrase-file",*passphrase)}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stdout, cmd.Stderr = out, os.Stderr
	return cmd.Run()
}

func identityLifecycle(ctx context.Context, operation string, args []string, out io.Writer) error {
	fs:=flag.NewFlagSet(operation,flag.ContinueOnError)
	dir:=fs.String("dir","","existing identity directory")
	unlock:=fs.String("unlock-key","","existing external unlock file")
	passphrase:=fs.String("passphrase-file","","existing passphrase file")
	signer:=fs.String("signer","","trusted signer executable")
	dst:=fs.String("out","","new identity directory (rewrap only)")
	newUnlock:=fs.String("new-unlock-key","","new external unlock file (rewrap only)")
	newPass:=fs.String("new-passphrase-file","","destination passphrase file (rewrap only)")
	if err:=fs.Parse(args);err!=nil{return err}
	if *dir==""||fs.NArg()!=0||(*unlock!=""&&*passphrase!="")||(*newUnlock!=""&&*newPass!=""){return usage()}
	if operation=="rewrap"&&*dst==""{return usage()}
	if operation=="identity-check"&&(*dst!=""||*newUnlock!=""||*newPass!=""){return usage()}
	exe,err:=signerPath(*signer)
	if err!=nil{return err}
	childArgs:=[]string{operation,"-dir",*dir}
	if *unlock!=""{childArgs=append(childArgs,"-unlock-key",*unlock)}
	if *passphrase!=""{childArgs=append(childArgs,"-passphrase-file",*passphrase)}
	if operation=="rewrap"{
		childArgs=append(childArgs,"-out",*dst)
		if *newUnlock!=""{childArgs=append(childArgs,"-new-unlock-key",*newUnlock)}
		if *newPass!=""{childArgs=append(childArgs,"-new-passphrase-file",*newPass)}
	}
	ctx,cancel:=context.WithTimeout(ctx,30*time.Second)
	defer cancel()
	cmd:=exec.CommandContext(ctx,exe,childArgs...)
	cmd.Stdout,cmd.Stderr=out,os.Stderr
	return cmd.Run()
}

func paths(dir string) (string, string, string) {
	return filepath.Join(dir, "identity.key"), filepath.Join(dir, "identity.pub"), filepath.Join(dir, "storage.key")
}

func endpoint(ctx context.Context, args []string, server bool, in io.Reader, out io.Writer) (retErr error) {
	fs := flag.NewFlagSet("endpoint", flag.ContinueOnError)
	profile := fs.String("profile", "", "required: lock-s or lock-s-apex")
	dir := fs.String("identity", "", "identity directory created by keygen")
	peer := fs.String("peer", "", "authenticated peer public key file")
	signer := fs.String("signer", "", "trusted signer executable; default sibling eva-signerd")
	unlockOverride := fs.String("unlock-key", "", "optional separately stored unlock key file")
	passphrase:=fs.String("passphrase-file","","separately protected passphrase file")
	auditDir := fs.String("audit-dir", "", "optional existing signer audit directory")
	echoDir:=fs.String("echo-dir","","explicit ECHO-R consent; new single-session receipt directory")
	addr := fs.String("address", "127.0.0.1:7443", "TCP address")
	once := fs.Bool("once", false, "server: exit after one connection")
	timeout := fs.Duration("timeout", 20*time.Second, "client message completion deadline")
	spacing:=fs.Duration("min-turn-spacing",time.Second,"minimum signed-profile turn spacing")
	stats:=fs.Bool("stats",false,"report session and signer metrics to stderr")
	if err := fs.Parse(args); err != nil { return err }
	if fs.NArg() != 0 || *dir == "" || *peer == "" || (*profile != "lock-s" && *profile != "lock-s-apex") || *timeout <= 0 || (!server && *once) || (*unlockOverride!=""&&*passphrase!="") || (server&&*echoDir!=""&&!*once) {
		return usage()
	}
	absolute, err := filepath.Abs(*dir)
	if err != nil { return err }
	key, public, unlock := paths(absolute)
	if *unlockOverride != "" {
		unlock, err = filepath.Abs(*unlockOverride)
		if err != nil { return err }
	}
	if *passphrase!=""{unlock,err=filepath.Abs(*passphrase);if err!=nil{return err}}
	if *unlockOverride=="" && *passphrase=="" { fmt.Fprintln(os.Stderr, colocatedWarning) }
	localEd, localPQ, err := evagalaxy.LoadPeerKeys(public)
	if err != nil { return err }
	ed, pq, err := evagalaxy.LoadPeerKeys(*peer)
	if err != nil { return err }
	if len(pq) != 1952 || len(localPQ) != 1952 { return errors.New("composite identities required") }
	exe, err := signerPath(*signer)
	if err != nil { return err }
	role := fk1.Client
	if server { role = fk1.Server }
	child, err := evagalaxy.StartConsentSignerClient(exe,key,unlock,*passphrase!="",role,localEd,localPQ,3*time.Second,*auditDir,*echoDir!="")
	if err != nil { return err }
	defer func(){retErr=errors.Join(retErr,child.Close());if *stats{reportProcess(child)}}()
	if err:=child.CheckReady(*profile=="lock-s-apex");err!=nil{return fmt.Errorf("signer readiness: %w",err)}
	cfg := evagalaxy.Config{Peer:ed, PeerPQ:pq, LockS:true, LockSigner:child, OpeningPQ:*profile=="lock-s-apex",MinTurnSpacing:*spacing,EchoConsent:*echoDir!=""}
	fmt.Fprintln(os.Stderr, version, "-", disclaimer)
	fmt.Fprintf(os.Stderr, "peer Ed25519 SHA-256 %x; ML-DSA-65 SHA-256 %x\n", sha256.Sum256(ed), sha256.Sum256(pq))
	if server { return serve(ctx, *addr, cfg, *once, out,*stats,*echoDir) }
	raw, err := (&net.Dialer{Timeout:10*time.Second}).DialContext(ctx, "tcp", *addr)
	if err != nil { return err }
	c, err := evagalaxy.Client(raw, cfg)
	if err != nil { return err }
	defer c.Close()
	if *stats{defer reportConn(c)}
	if err:=client(ctx,c,in,out,*timeout,*echoDir);err!=nil{return err}
	closeCtx,cancel:=context.WithTimeout(ctx,12*time.Second)
	defer cancel()
	result,err:=c.CloseGraceful(closeCtx)
	if *stats{b,_:=json.Marshal(result);fmt.Fprintln(os.Stderr,"EVA-CLOSE "+string(b))}
	return err
}

func cancelConnection(ctx context.Context, c *evagalaxy.Conn) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done(): c.Close()
		case <-done:
		}
	}()
	return func(){ close(done) }
}

func serve(ctx context.Context, addr string, cfg evagalaxy.Config, once bool, out io.Writer,stats bool,echoDir string) error {
	ln, err := evagalaxy.Listen("tcp", addr, cfg)
	if err != nil { return err }
	defer ln.Close()
	done := make(chan struct{})
	defer close(done)
	go func(){ select { case <-ctx.Done(): ln.Close(); case <-done: } }()
	fmt.Fprintf(out, "LISTEN %s\n", ln.Addr())
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil { return nil }
			// A failed handshake terminates this invocation; restart explicitly.
			return err
		}
		err = echo(ctx, c,stats,echoDir)
		if err != nil && ctx.Err() == nil { return err }
		if once || ctx.Err() != nil { return nil }
	}
}

func echo(ctx context.Context, c *evagalaxy.Conn,stats bool,echoDir string) error {
	defer c.Close()
	if stats{defer reportConn(c)}
	var ledger *evagalaxy.EchoLedger
	if echoDir!=""{var err error;ledger,err=evagalaxy.NewEchoLedger(c,echoDir);if err!=nil{return err}}
	stop := cancelConnection(ctx, c)
	defer stop()
	for {
		m, err := c.Recv()
		if errors.Is(err, evagalaxy.ErrPeerClosed) || ctx.Err() != nil { return nil }
		if err != nil { return err }
		if m.Epoch == 0 { return errors.New("unexpected application epoch") }
		if err := c.Send(m.Data); err != nil { return err }
		if ledger!=nil{if err:=ledger.ServerCheckpoint();err!=nil{return fmt.Errorf("receipt exchange: %w",err)}}
	}
}

func client(ctx context.Context, c *evagalaxy.Conn, in io.Reader, out io.Writer, timeout time.Duration,echoDir string) error {
	var ledger *evagalaxy.EchoLedger
	if echoDir!=""{var err error;ledger,err=evagalaxy.NewEchoLedger(c,echoDir);if err!=nil{return err}}
	stop := cancelConnection(ctx, c)
	defer stop()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 4096), evagalaxy.MaxMessageSize+1)
	for sc.Scan() {
		if ctx.Err() != nil { return ctx.Err() }
		data := append([]byte(nil), sc.Bytes()...)
		timer := time.AfterFunc(timeout, func(){ c.Close() })
		err := c.Send(data)
		if err == nil {
			var m evagalaxy.Message
			m, err = c.Recv()
			if err == nil {
				if m.Epoch == 0 || string(m.Data) != string(data) {
					err = errors.New("unexpected reply")
				} else {
					_, err = fmt.Fprintf(out, "CONFIRMED epoch=%d %s\n", m.Epoch, m.Data)
					if err==nil&&ledger!=nil{if e:=ledger.ClientCheckpoint(m.Epoch+1);e!=nil{err=fmt.Errorf("confirmed reply received; receipt exchange: %w",e)}}
				}
			}
		}
		if !timer.Stop() && err == nil { err = errors.New("message deadline expired") }
		if err != nil { return err }
	}
	return sc.Err()
}

func reportConn(c *evagalaxy.Conn){
	b,err:=json.Marshal(c.Stats())
	if err==nil{fmt.Fprintln(os.Stderr,"EVA-STATS "+string(b))}
}
func reportProcess(child *evagalaxy.LockSignerClient){
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	b,err:=json.Marshal(struct{
		Signer evagalaxy.SignerMetrics
		AppHeapAlloc uint64
		AppTotalAlloc uint64
	}{child.Metrics(),m.HeapAlloc,m.TotalAlloc})
	if err==nil{fmt.Fprintln(os.Stderr,"EVA-PROCESS "+string(b))}
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
