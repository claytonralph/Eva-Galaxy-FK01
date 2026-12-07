//go:build echo_observe_lab && go1.27

package evagalaxy

// This fixture runs only inside the Go test harness, with two child processes
// on loopback and fixed public sample messages. Private identities stay in
// their originating process; files carry public pins, readiness and evidence.
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-FK01/internal/echoreceipt"
)

func processPublish(t *testing.T, path string, value any) {
	t.Helper()
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".tmp", append(b, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}
func processWait(t *testing.T, path string, value any) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := os.Stat(path)
		if err == nil {
			if err = echoreceipt.Read(path, value); err != nil {
				t.Fatal(err)
			}
			return
		}
		if !os.IsNotExist(err) || time.Now().After(deadline) {
			t.Fatalf("rendezvous %s: %v", filepath.Base(path), err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
func processSnapshot(t *testing.T, c *Conn, count uint64) localObservation {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		o := localSnapshot(c)
		if o.Count == count {
			return o
		}
		if o.Count > count || time.Now().After(deadline) {
			t.Fatalf("checkpoint %d, wanted %d", o.Count, count)
		}
		time.Sleep(time.Millisecond)
	}
}
func TestEchoSeparateWorker(t *testing.T) {
	root, role := os.Getenv("ECHO_PROCESS_LAB_DIR"), os.Getenv("ECHO_PROCESS_LAB_ROLE")
	if root == "" {
		t.Skip("child fixture only")
	}
	if role != "client" && role != "server" {
		t.Fatal("invalid fixture role")
	}
	peer := "client"
	if role == "client" {
		peer = "server"
	}
	id, err := GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	self := echoreceipt.Pin{Role: role, Ed: id.Public(), PQ: id.PQPublic()}
	processPublish(t, filepath.Join(root, role+"-pin.json"), self)
	var remote echoreceipt.Pin
	processWait(t, filepath.Join(root, peer+"-pin.json"), &remote)
	if remote.Role != peer {
		t.Fatal("unexpected peer role")
	}
	pins := []echoreceipt.Pin{self, remote}
	if role == "server" {
		pins = []echoreceipt.Pin{remote, self}
	}
	cfg := Config{Identity: id, Peer: remote.Ed, PeerPQ: remote.PQ, TurnInterval: 30 * time.Second, LockTimeout: 2 * time.Second, MaxUnconfirmedAge: 40 * time.Second, ConfirmDelay: 30 * time.Millisecond, TickInterval: 10 * time.Millisecond}
	var c *Conn
	if role == "server" {
		l, e := Listen("tcp", "127.0.0.1:0", cfg)
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		processPublish(t, filepath.Join(root, "address.json"), l.Addr().String())
		c, err = l.Accept()
	} else {
		var addr string
		processWait(t, filepath.Join(root, "address.json"), &addr)
		host, _, e := net.SplitHostPort(addr)
		if e != nil || host != "127.0.0.1" {
			t.Fatal("fixture must use loopback")
		}
		c, err = Dial("tcp", addr, cfg)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Stats().Profile != "eva-galaxy/0.2+mldsa65" {
		t.Fatal("unexpected profile")
	}
	send := func(b []byte) {
		t.Helper()
		if e := c.Send(b); e != nil {
			t.Fatal(e)
		}
	}
	recv := func() []byte {
		t.Helper()
		m, e := c.Recv()
		if e != nil {
			t.Fatal(e)
		}
		return m.Data
	}
	var view []echoreceipt.Receipt
	previous := echoreceipt.Genesis()
	for i := 0; i < 8; i++ {
		sample := []byte(fmt.Sprintf("ordinary sample %d", i))
		if role == "client" {
			send(sample)
			if !bytes.Equal(recv(), sample) {
				t.Fatal("sample reply mismatch")
			}
		} else {
			if !bytes.Equal(recv(), sample) {
				t.Fatal("sample request mismatch")
			}
			send(sample)
		}
		observation := processSnapshot(t, c, uint64(2+4*i))
		own, e := localSign(role, id, observation, previous)
		if e != nil {
			t.Fatal(e)
		}
		previous, e = echoreceipt.Fingerprint(own)
		if e != nil {
			t.Fatal(e)
		}
		// Only checkpoint readiness is shared, not transcript values or signatures.
		processPublish(t, filepath.Join(root, fmt.Sprintf("%s-ready-%d.json", role, i)), true)
		var ready bool
		processWait(t, filepath.Join(root, fmt.Sprintf("%s-ready-%d.json", peer, i)), &ready)
		if !ready {
			t.Fatal("peer not ready")
		}
		raw, e := json.Marshal(own)
		if e != nil {
			t.Fatal(e)
		}
		var other echoreceipt.Receipt
		if role == "client" {
			send(raw)
			if e = json.Unmarshal(recv(), &other); e != nil {
				t.Fatal(e)
			}
			view = append(view, own, other)
		} else {
			if e = json.Unmarshal(recv(), &other); e != nil {
				t.Fatal(e)
			}
			send(raw)
			view = append(view, other, own)
		}
		if other.Role != peer || other.Count != observation.Count || other.Session != observation.Session {
			t.Fatal("unexpected peer checkpoint")
		}
		r, e := echoreceipt.Review(pins, echoreceipt.Export{Format: echoreceipt.Format, Receipts: view})
		if e != nil {
			t.Fatal(e)
		}
		if r.Agreement != i+1 || r.Incomplete != 0 || r.Conflict != 0 {
			t.Fatal("checkpoint verification mismatch")
		}
		t.Logf("%s pid=%d checkpoint=%d agreement=%d", role, os.Getpid(), observation.Count, r.Agreement)
	}
	processPublish(t, filepath.Join(root, role+"-receipts.json"), echoreceipt.Export{Format: echoreceipt.Format, Receipts: view})
	processPublish(t, filepath.Join(root, role+"-done.json"), true)
	var done bool
	processWait(t, filepath.Join(root, peer+"-done.json"), &done)
	if !done {
		t.Fatal("peer not finished")
	}
}
func TestEchoSeparateProcesses(t *testing.T) {
	root := t.TempDir()
	if dest := os.Getenv("ECHO_PROCESS_LAB_EVIDENCE"); dest != "" {
		if err := os.Mkdir(dest, 0700); err != nil {
			t.Fatal(err)
		}
		root = dest
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		role   string
		output []byte
		err    error
	}
	results := make(chan result, 2)
	for _, role := range []string{"client", "server"} {
		go func(role string) {
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestEchoSeparateWorker$", "-test.v", "-test.timeout=40s")
			cmd.Env = append(os.Environ(), "ECHO_PROCESS_LAB_DIR="+root, "ECHO_PROCESS_LAB_ROLE="+role)
			out, e := cmd.CombinedOutput()
			results <- result{role, out, e}
		}(role)
	}
	for i := 0; i < 2; i++ {
		r := <-results
		t.Logf("%s child:\n%s", r.role, r.output)
		if r.err != nil {
			t.Errorf("%s child: %v", r.role, r.err)
		}
	}
	if t.Failed() {
		return
	}
	var pins []echoreceipt.Pin
	for _, role := range []string{"client", "server"} {
		var p echoreceipt.Pin
		processWait(t, filepath.Join(root, role+"-pin.json"), &p)
		pins = append(pins, p)
	}
	processPublish(t, filepath.Join(root, "trusted-sample-pins.json"), pins)
	var left, right []byte
	for _, role := range []string{"client", "server"} {
		var x echoreceipt.Export
		processWait(t, filepath.Join(root, role+"-receipts.json"), &x)
		r, e := echoreceipt.Review(pins, x)
		if e != nil || r.Agreement != 8 || r.Signatures != 32 || r.Links != 14 || r.Incomplete != 0 || r.Conflict != 0 {
			t.Fatalf("%s: %+v %v", role, r, e)
		}
		processPublish(t, filepath.Join(root, role+"-report.json"), r)
		b, e := os.ReadFile(filepath.Join(root, role+"-receipts.json"))
		if e != nil {
			t.Fatal(e)
		}
		if role == "client" {
			left = b
		} else {
			right = b
		}
	}
	if !bytes.Equal(left, right) {
		t.Fatal("endpoint export mismatch")
	}
	t.Log("two child processes, 8 matching checkpoint pairs, 32 signatures, 14 links, byte-identical exports")
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
