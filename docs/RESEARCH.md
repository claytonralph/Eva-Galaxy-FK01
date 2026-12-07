# Research basis

Eva-Galaxy implements the FK-1 HARDEN candidate (Research Note 17) inside hybrid post-quantum TLS 1.3, following Notes 14–19 of the EVA-GALAXY programme. The full research bundle (notes, registers, formal models, evidence) is published separately; the consolidated report summarises it. Eva-Galaxy is a product fork: the research baseline and the HARDEN candidate themselves are unchanged.

| Note | Operation | What it contributed |
| --- | --- | --- |
| 14 | FK-1 design | Trajectory, turn, lock; record format; attack test suite and mutation method |
| 15 | ASCENSION | Formal definitions G1–G6; SHA-256 transcript (3× faster); record bound; tentative-data API |
| 16 | THEOREM | Property register P1–P20; found one-sided detection; quantum boundaries |
| 17 | HARDEN | Two-sided lock; lifecycle, timers and abort reasons; delivery epochs; FK1-v2 key schedule; composite signature combiner |
| 18 | AXIOM | Key-schedule cases C1–C4 and CONCAT-PRF; composition limits; 28 proof obligations; reviewer dossier |
| 19 | ORACLE | Literature review of the obligations (0 satisfied, 1 established, 4 component/idealised, 3 sketched, 3 empirical, 17 open); dual-PRF route for the key schedule; ACD19 as the recommended framework |

## v0.1 changes relative to the research candidate

| Change | Research item closed |
| --- | --- |
| FK-1 epoch 0 derived from the TLS 1.3 exporter of an X25519MLKEM768 handshake | P17 (epoch 0 post-quantum), within this deployment |
| LC-6 enforced in `fk1.NewSession` and `evagalaxy.Config` | LC-6 open item (Note 17) |
| `TestHybridBindsBothSharedSecrets` | M9 blind spot (Notes 14–17) and new mutant M22 |
| Signed mode mandatory in the transport; SHA-256 transcript by default | Note 17 recommendation |
| `Recv` releases only confirmed data; discards tentative data on abort | H05 application contract, enforced by the API |

## v0.2 changes and the evidence for each

| Change | Research item addressed | Evidence (not proof) |
| --- | --- | --- |
| Length-prefixed encodings; length checks before signature verification | PO-KS7 (encoding injectivity). The v0.1 code used plain concatenation; the ek/X boundary could shift and still verify, and was caught only later as a malformed key | Injective by construction (SPEC §4); `TestV02EncodingInjective`; mutants M28, M29 |
| Nested FK1-v3 schedule | CONCAT-PRF dependency of the key schedule (Notes 18–19) replaced by a dual-PRF argument for the root-key-revealed case | `TestV02NestedScheduleSensitivity`; mutants M24–M26; known-answer vectors |
| Dual-KEM turn | Single point of failure in the responder-only encapsulation | `TestV02StolenInFlightTurn` (single-KEM exposure kept as a negative finding); mutants M27, M31–M33 |
| Turn-rate limit; resource bounds | Resource-exhaustion gaps found when reviewing the v0.1 prototype (unbounded buffers, unlimited peer turns) | `TestV02TurnRateLimit`, `TestV02*Bound*`, `TestV02RekeyFloodThrottledLocally`; mutant M30 |
| Composite ML-DSA-65 + Ed25519 turn signatures | Post-quantum turn authentication (Note 16 quantum boundary; Note 17 H03) | Fake-scheme tests; shim run against the documented Go 1.27 API; **real ML-DSA not yet run** |
| Placebo-controlled detection experiment | Empirical side of the detection claims: false-alarm rate of tamper evidence | `docs/evidence/placebo_v0.2.csv`: 0/1,600 false alarms; 200/200 detection per stolen-key MITM attack |

Nothing in v0.2 re-grades a proof obligation. Re-classifying PO-KS7 and the key-schedule items is a job for the next review, not this release.

## What remains open

- A proof for the nested schedule in the FK-1 setting (the dual-PRF result covers HMAC, not the whole schedule); the ss_X-only case still needs a random-oracle-style assumption; G2 across unbounded epochs; tightness.
- A composition proof for the dual-KEM turn within a secure-messaging framework (ACD19 recommended in Note 19).
- Running the ML-DSA-65 path on a real Go 1.27 toolchain; post-quantum authentication of the TLS handshake itself.
- Running the ProVerif models; a Tamarin model for unbounded epochs and lifecycle invariants; updating both for the three-message turn.
- Cross-implementation test vectors; independent review (gate R6); implementation audit.
