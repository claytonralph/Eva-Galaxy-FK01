//go:build go1.27

// Package echoreceipt encodes and reviews ECHO-R receipt assertions.
package echoreceipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
)

const Context = "Eva-Galaxy ECHO receipt lab v1"
const Format = "ECHO-R-local-chained-receipt-v1"
const V1Context = "Eva-Galaxy ECHO receipt v1"
const V1Format = "ECHO-R-chained-receipt-v1"
const maxInput = 2 << 20

type Receipt struct {
	Role       string `json:"role"`
	Count      uint64 `json:"confirmed_epochs"`
	Session    string `json:"session_digest"`
	Transcript string `json:"transcript_digest"`
	Previous   string `json:"previous_receipt_sha256"`
	Ed         []byte `json:"ed25519_signature"`
	PQ         []byte `json:"mldsa65_signature"`
}
type Pin struct {
	Role string `json:"role"`
	Ed   []byte `json:"ed25519_public"`
	PQ   []byte `json:"mldsa65_public"`
}
type Export struct {
	Format   string    `json:"format"`
	Receipts []Receipt `json:"receipts"`
}
type Checkpoint struct {
	Count   uint64 `json:"confirmed_epochs"`
	Verdict string `json:"verdict"`
}
type Report struct {
	Format      string       `json:"format"`
	Session     string       `json:"session_digest"`
	Signatures  int          `json:"verified_signatures"`
	Links       int          `json:"verified_predecessor_links"`
	Checkpoints []Checkpoint `json:"checkpoints"`
	Agreement   int          `json:"agreement"`
	Incomplete  int          `json:"incomplete"`
	Conflict    int          `json:"conflict"`
	Limitation  string       `json:"limitation"`
}

func Genesis() string      { return hex.EncodeToString(make([]byte, 32)) }
func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func fixed(s string) ([]byte, error) {
	b, e := hex.DecodeString(s)
	if e != nil || len(b) != 32 || hex.EncodeToString(b) != s {
		return nil, fmt.Errorf("invalid 32-byte laboratory field")
	}
	return b, nil
}

// All fields below are fixed or bounded; length prefixes match SPEC section 4.
func pack(fields ...[]byte) []byte {
	var b bytes.Buffer
	for _, f := range fields {
		var n [2]byte
		binary.BigEndian.PutUint16(n[:], uint16(len(f)))
		b.Write(n[:])
		b.Write(f)
	}
	return b.Bytes()
}
func receiptContext(format string) (string, error) {
	switch format {
	case Format:
		return Context, nil
	case V1Format:
		return V1Context, nil
	default:
		return "", fmt.Errorf("unsupported receipt format")
	}
}

// Body preserves the historical laboratory signing domain.
func Body(r Receipt) ([]byte, error) { return BodyFor(Format, r) }

// BodyFor selects one explicit signature domain; it never tries a fallback.
func BodyFor(format string, r Receipt) ([]byte, error) {
	context, err := receiptContext(format)
	if err != nil {
		return nil, err
	}
	if (r.Role != "client" && r.Role != "server") || r.Count == 0 {
		return nil, fmt.Errorf("invalid laboratory checkpoint")
	}
	s, e := fixed(r.Session)
	if e != nil {
		return nil, e
	}
	t, e := fixed(r.Transcript)
	if e != nil {
		return nil, e
	}
	p, e := fixed(r.Previous)
	if e != nil {
		return nil, e
	}
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], r.Count)
	return pack([]byte(context), []byte(r.Role), s, n[:], t, p), nil
}
func Fingerprint(r Receipt) (string, error) { return FingerprintFor(Format, r) }

// FingerprintFor binds the predecessor hash to the selected signature domain.
func FingerprintFor(format string, r Receipt) (string, error) {
	b, e := BodyFor(format, r)
	if e != nil {
		return "", e
	}
	if len(r.Ed) != 64 || len(r.PQ) != 3309 {
		return "", fmt.Errorf("invalid signature size")
	}
	return hash(pack(b, r.Ed, r.PQ)), nil
}
func Read(path string, v any) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxInput+1))
	if e != nil {
		return e
	}
	if len(b) > maxInput {
		return fmt.Errorf("input exceeds laboratory limit")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(v); e != nil {
		return e
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return fmt.Errorf("extra JSON content")
	}
	return nil
}

// Review expects an ordered local export beginning at its first receipt, not a
// partial network stream or an externally witnessed append-only ledger.
func Review(pins []Pin, data Export) (Report, error) {
	out := Report{Format: Format, Checkpoints: []Checkpoint{}, Limitation: "Local laboratory assertions only. No external identity, epoch provenance, completeness, timing, attribution or fair exchange established."}
	context, err := receiptContext(data.Format)
	if err != nil || len(pins) != 2 || len(data.Receipts) > 256 {
		return out, fmt.Errorf("unsupported laboratory collection")
	}
	out.Format = data.Format
	if data.Format == V1Format {
		out.Limitation = "Signed receipt assertions only. No independent epoch provenance, external identity, completeness, timing, attribution or fair exchange established."
	}
	type public struct {
		ed ed25519.PublicKey
		pq *mldsa.PublicKey
	}
	keys := map[string]public{}
	for _, p := range pins {
		if (p.Role != "client" && p.Role != "server") || len(p.Ed) != 32 || len(p.PQ) != 1952 {
			return out, fmt.Errorf("invalid public pin")
		}
		if _, ok := keys[p.Role]; ok {
			return out, fmt.Errorf("duplicate public role")
		}
		k, e := mldsa.NewPublicKey(mldsa.MLDSA65(), p.PQ)
		if e != nil {
			return out, e
		}
		keys[p.Role] = public{p.Ed, k}
	}
	if bytes.Equal(pins[0].Ed, pins[1].Ed) || bytes.Equal(pins[0].PQ, pins[1].PQ) {
		return out, fmt.Errorf("distinct role keys required")
	}
	last := map[string]Receipt{}
	prev := map[string]string{"client": Genesis(), "server": Genesis()}
	groups := map[uint64]map[string]string{}
	for _, r := range data.Receipts {
		b, e := BodyFor(data.Format, r)
		if e != nil {
			return out, e
		}
		k := keys[r.Role]
		fp, e := FingerprintFor(data.Format, r)
		if e != nil {
			return out, e
		}
		if !ed25519.Verify(k.ed, b, r.Ed) || mldsa.Verify(k.pq, b, r.PQ, &mldsa.Options{Context: context}) != nil {
			return out, fmt.Errorf("invalid laboratory signature")
		}
		if out.Session == "" {
			out.Session = r.Session
		}
		if out.Session != r.Session {
			return out, fmt.Errorf("one session per export")
		}
		if r.Previous != prev[r.Role] || r.Count <= last[r.Role].Count {
			return out, fmt.Errorf("unordered or incomplete receipt chain")
		}
		if last[r.Role].Count != 0 {
			out.Links++
		}
		last[r.Role] = r
		prev[r.Role] = fp
		if groups[r.Count] == nil {
			groups[r.Count] = map[string]string{}
		}
		groups[r.Count][r.Role] = r.Transcript
		out.Signatures += 2
	}
	counts := make([]uint64, 0, len(groups))
	for n := range groups {
		counts = append(counts, n)
	}
	sort.Slice(counts, func(i, j int) bool { return counts[i] < counts[j] })
	for _, n := range counts {
		g := groups[n]
		s := "INCOMPLETE"
		if len(g) == 2 {
			if g["client"] == g["server"] {
				s = "AGREEMENT"
				out.Agreement++
			} else {
				s = "CONFLICT"
				out.Conflict++
			}
		} else {
			out.Incomplete++
		}
		out.Checkpoints = append(out.Checkpoints, Checkpoint{n, s})
	}
	return out, nil
}
