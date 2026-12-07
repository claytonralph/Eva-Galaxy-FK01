//go:build echo_observe_lab && go1.27

package evagalaxy

// This fixture runs only inside the Go test harness, with two child processes
// on loopback and fixed public sample messages. Private identities stay in
// their originating process; files carry public pins, startup, completion and evidence.
// There is no per-checkpoint readiness rendezvous. This is a fixed public workload.
import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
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

func TestEchoScheduleWorker(t *testing.T) {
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
	apex := os.Getenv("ECHO_SCHEDULE_LAB_APEX") == "on"
	cfg := Config{Identity: id, Peer: remote.Ed, PeerPQ: remote.PQ, OpeningPQ: apex, TurnInterval: 30 * time.Second, LockTimeout: 2 * time.Second, MaxUnconfirmedAge: 40 * time.Second, ConfirmDelay: 30 * time.Millisecond, TickInterval: 10 * time.Millisecond}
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
	expected := "eva-galaxy/0.2+mldsa65"
	if apex {
		expected += "+apex-lab"
	}
	if c.Stats().Profile != expected {
		t.Fatal("unexpected profile")
	}
	if apex {
		cs := c.tc.ConnectionState()
		if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != expected || len(cs.PeerCertificates) != 1 {
			t.Fatal("unexpected APEX opening state")
		}
		crt := cs.PeerCertificates[0]
		pk, ok := crt.PublicKey.(*mldsa.PublicKey)
		if !ok || pk.Parameters() != mldsa.MLDSA65() || crt.SignatureAlgorithm != x509.MLDSA65 {
			t.Fatal("expected native ML-DSA-65 peer certificate")
		}
		t.Logf("%s pid=%d profile=%s native ML-DSA-65 peer certificate", role, os.Getpid(), expected)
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
	// Fixed laboratory capability messages, not a production protocol extension.
	local := []byte("echo-lab-v1:off")
	if os.Getenv("ECHO_SCHEDULE_LAB_OFFER") == "on" {
		local = []byte("echo-lab-v1:on")
	}
	var offer []byte
	if role == "client" {
		send(local)
		offer = recv()
	} else {
		offer = recv()
		send(local)
	}
	if !bytes.Equal(offer, []byte("echo-lab-v1:on")) && !bytes.Equal(offer, []byte("echo-lab-v1:off")) {
		t.Fatal("unexpected lab capability")
	}
	enabled := bytes.Equal(local, []byte("echo-lab-v1:on")) && bytes.Equal(offer, []byte("echo-lab-v1:on"))
	processSnapshot(t, c, 2)
	processPublish(t, filepath.Join(root, role+"-capability.json"), enabled)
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
		if !enabled {
			processSnapshot(t, c, uint64(4+2*i))
			continue
		}
		observation := processSnapshot(t, c, uint64(4+4*i))
		own, e := localSign(role, id, observation, previous)
		if e != nil {
			t.Fatal(e)
		}
		previous, e = echoreceipt.Fingerprint(own)
		if e != nil {
			t.Fatal(e)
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
func TestEchoScheduleProcesses(t *testing.T) {
	root := t.TempDir()
	if dest := os.Getenv("ECHO_SCHEDULE_LAB_EVIDENCE"); dest != "" {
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
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestEchoScheduleWorker$", "-test.v", "-test.timeout=40s")
			offer := os.Getenv("ECHO_SCHEDULE_LAB_CLIENT")
			if role == "server" {
				offer = os.Getenv("ECHO_SCHEDULE_LAB_SERVER")
			}
			cmd.Env = append(os.Environ(), "ECHO_SCHEDULE_LAB_OFFER="+offer, "ECHO_PROCESS_LAB_DIR="+root, "ECHO_PROCESS_LAB_ROLE="+role)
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
	enabled := os.Getenv("ECHO_SCHEDULE_LAB_CLIENT") == "on" && os.Getenv("ECHO_SCHEDULE_LAB_SERVER") == "on"
	want, signatures, links := 0, 0, 0
	if enabled {
		want, signatures, links = 8, 32, 14
	}
	var left, right []byte
	for _, role := range []string{"client", "server"} {
		var agreed bool
		processWait(t, filepath.Join(root, role+"-capability.json"), &agreed)
		if agreed != enabled {
			t.Fatal("capability agreement mismatch")
		}
		var x echoreceipt.Export
		processWait(t, filepath.Join(root, role+"-receipts.json"), &x)
		r, e := echoreceipt.Review(pins, x)
		if e != nil || r.Agreement != want || r.Signatures != signatures || r.Links != links || r.Incomplete != 0 || r.Conflict != 0 {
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
	t.Logf("two child processes, enabled=%v, %d matching checkpoint pairs, %d signatures, %d links, byte-identical exports", enabled, want, signatures, links)
}

// Modified for SDK v0.1.0 repository namespace migration (2026-12-07).
