# Eva-Galaxy Protocol Specification, v0.2 (draft)

Status: draft for review. Normative keywords MUST, SHOULD and MAY are used informally. Nothing here is a security proof. Local confirmation and evidence labels describe implementation state, not independent transcript integrity or attribution under all compromise models. NEMESIS II (Notes 21/21-A) reports an outstanding conditional confirmation-integrity concern. This draft describes the base profiles; APEX and ECHO-R remain experimental additions. Changes from v0.1 are marked **[v0.2]**.

## 1. Layers

```
application  Recv returns only confirmed data; bounded buffers
FK-1         turns, chain, lock, lifecycle          (fk1/)
framing      uint32 big-endian length ‖ FK-1 record (evagalaxy/)
TLS 1.3      X25519MLKEM768, mutual pinned auth     (crypto/tls)
TCP
```

## 2. TLS profile

- TLS 1.3 only. Supported groups: `X25519MLKEM768` (0x11EC) only. A peer offering no hybrid group MUST fail the handshake.
- Both endpoints present a self-signed X.509 certificate carrying their Ed25519 identity public key. Each endpoint MUST verify that the peer certificate's key equals the pinned peer key. CA chains are not used. The handshake, and therefore epoch 0, is classically authenticated.
- **[v0.2]** ALPN: exactly one of `eva-galaxy/0.2` (Ed25519 turn signatures) or `eva-galaxy/0.2+mldsa65` (composite turn signatures, §5.4). Each endpoint offers only its own profile; a mismatch MUST fail the handshake, and an endpoint MUST also check the negotiated value after the handshake.

## 3. FK-1 bootstrap from TLS

```
secret = TLS-Exporter("EXPORTER-Eva-Galaxy FK1-v3 secret",     context = empty, 32)   [v0.2: label v3]
sid    = TLS-Exporter("EXPORTER-Eva-Galaxy FK1-v3 session-id", context = empty, 32)
role   = Client for the TLS client, Server for the TLS server
```

FK-1 runs in signed mode. KDF suite: **[v0.2]** FK1-v3 nested (§5.3); dual KEM on; transcript hash SHA-256.

Epoch 0: `PRK = HKDF-Extract(salt = "FK1-v1 init" ‖ sid, ikm = secret)`; `RK_0, CK_c2s, CK_s2c = HKDF-Expand(PRK, "FK1 root" | "FK1 c2s" | "FK1 s2c")`.

## 4. Records and encodings

`header (18 bytes) = version(1)=2 ‖ type(1) ‖ epoch(8) ‖ seq(8)` **[v0.2: version 2]**, used as AEAD associated data. Types: DATA=1, TURN=2, TURN-RESP=3, LOCK=4, **[v0.2]** TURN-FIN=5. Payload: AES-256-GCM under per-record key and nonce:

```
key(32) ‖ nonce(12) ‖ CK' = cSHAKE256(CK, "FK1-v1 chain step")   (CK erased)
```

Each direction keeps a running hash (SHA-256) of every length-prefixed record of the current epoch, full ciphertext included.

**[v0.2] Encoding rule (PO-KS7).** `pack(f1, …, fn) = len16(f1) ‖ f1 ‖ … ‖ len16(fn) ‖ fn`, with `len16` a 2-byte big-endian length; a field longer than 65,535 bytes is an error. Every signed message, every hash input (`ctx`, `T_e`) and every turn body uses `pack`. For a fixed number of fields, `pack` is injective (each length prefix fixes where its field ends). Each message type starts with a distinct label field (`"FK1 turn"`, `"FK1 resp"`, `"FK1 fin"`, `"FK1 ctx"`, `"FK1 transcript"`), so messages of different types cannot collide. Decoders MUST reject trailing bytes and MUST check the exact length of every fixed-size field (ML-KEM-768 encapsulation key 1,184 bytes, ciphertext 1,088, X25519 share 32) **before** verifying any signature.

## 5. Turn (epoch e → e+1)

`T_{e−1}` is the previous epoch's transcript hash; `H` is SHA-256.

### 5.1 Single-KEM turn (FK1-v2 compatible flow; research configurations only)

1. Initiator: TURN = pack(ek_I, X_I, σ_I), σ_I over `pack("FK1 turn", role, sid, e, T_{e−1}, ek_I, X_I)`.
2. Responder: encapsulates to ek_I → (ct_R, ss_R); computes ss_X; TURN-RESP = pack(ct_R, X_R, σ_R), σ_R over `pack("FK1 resp", role, sid, e, T_{e−1}, H(ek_I ‖ X_I), ct_R, X_R, "")`.
3. Both derive with kem = [ss_R].

### 5.2 **[v0.2]** Dual-KEM turn (Eva-Galaxy default)

1. Initiator → TURN = pack(ek_I, X_I, σ_I) as in 5.1.
2. Responder: encapsulates to ek_I → (ct_R, ss_R); computes ss_X; generates a fresh ML-KEM-768 key pair (dk_R, ek_R); sends TURN-RESP = pack(ct_R, X_R, ek_R, σ_R), σ_R over `pack("FK1 resp", role, sid, e, T_{e−1}, H(ek_I ‖ X_I), ct_R, X_R, ek_R)`. TURN-RESP is the responder's **last epoch-e record**: it MUST NOT send again until TURN-FIN has been processed.
3. Initiator: decapsulates ct_R → ss_R; encapsulates to ek_R → (ct_I, ss_I); sends TURN-FIN = pack(ct_I, σ_F) as its last epoch-e record, σ_F over `pack("FK1 fin", role, sid, e, T_{e−1}, H(ek_I ‖ X_I), ct_R, X_R, ek_R, ct_I)`; derives; sends LOCK_I as its first epoch-(e+1) record.
4. Responder, on TURN-FIN: verifies σ_F, decapsulates ct_I → ss_I, derives, switches its send direction to e+1.

Both derive with kem = [ss_R, ss_I] and public values (ek_I, X_I, ct_R, X_R, ek_R, ct_I). TURN-FIN and LOCK_I travel together, so the extra message adds no round trip.

Intended dual-KEM property (conditional; composition proof outstanding): the new epoch is secret if either KEM exchange is uncompromised (for example, an attacker that steals one side's in-flight turn state, including its decapsulation key). It gives **no** protection if one party's random number generator is broken, because in ML-KEM the encapsulator's coin determines the shared secret.

### 5.3 Key schedules

```
ctx = H(pack("FK1 ctx", sid, e, T_{e−1}, public values...))          [v0.2: pack]

FK1-v2 (KDFSHA256):        PRK = HKDF-Extract(salt = RK_e, ikm = ss_kem... ‖ ss_X)
[v0.2] FK1-v3 (nested):    P_0 = RK_e
                           P_i = HKDF-Extract(salt = P_{i−1}, ikm = ss_kem_i)   for each KEM secret, in order
                           PRK = HKDF-Extract(salt = P_k, ikm = ss_X)

RK_{e+1}, CK_c2s, CK_s2c, K_lock = HKDF-Expand(PRK, label ‖ ctx, 32)   labels "FK1 root|c2s|s2c|lock"
```

Rationale for the nested schedule: `HKDF-Extract(salt, ikm) = HMAC(salt, ikm)`. If the attacker knows RK_e, the step that consumes an unknown, uniform 32-byte ML-KEM secret is HMAC keyed through its message input (the dual-PRF / "swap" setting analysed by Backendal, Bellare, Günther and Scarlata, 2023, Thm 11, as reviewed in Notes 18–19). Every later step is HMAC keyed with a pseudorandom value (an ordinary PRF). The X25519 secret is not uniform, so it goes last. The case where only ss_X is unknown (KEM broken *and* root key known) still needs a random-oracle-style extraction assumption. This is an argument, not a checked proof.

### 5.4 **[v0.2]** Turn signatures

With ALPN `eva-galaxy/0.2`: Ed25519. With `eva-galaxy/0.2+mldsa65`: AND-composite (`fk1.CompositeSigner`) of ML-DSA-65 (FIPS 204, context string `"Eva-Galaxy/0.2 FK1 turn"`) and Ed25519, both over the representative `"FK1-CompositeSig-v1" ‖ len(label) ‖ label ‖ SHA-512(msg)`. Both MUST verify. This is structured after, but is not, RFC 10073.

### 5.5 Cut-over and lock

- The initiator's first epoch-(e+1) record MUST be its LOCK. The epoch transcript is `T_e = H(pack("FK1 transcript", sid, e, T_{e−1}, H_c2s, H_s2c))` **[v0.2: pack]**.
- `LOCK_role = HMAC-SHA-256(K_lock, "FK1 lock" ‖ role ‖ T_e)`. The responder MUST send LOCK_R **before** verifying LOCK_I (two-sided lock). Each side verifies the peer's tag; on success, epoch e is **confirmed**.
- No party sends DATA under epoch e+1 keys before its lock condition holds. Simultaneous turns: the TURN with the lower hash is ignored.

### 5.6 **[v0.2]** Turn-rate limit

An endpoint MAY bound peer-initiated turns with a token bucket (rate r per second, burst 10); exceeding it aborts with ProtocolViolation. Eva-Galaxy uses r = 50, and each endpoint limits its own turns to 0.8·r with burst 8, to reduce the chance of a compliant endpoint exceeding its peer's limit.

## 6. Lifecycle

States: Active, TurnInFlight, AwaitingLock, Closed. Abort reasons: TamperDetected, AuthFailure, ProtocolViolation, LockTimeout, EpochExpired, RecordBound, LocalClose. Every abort is terminal; there is no in-session recovery. A dual-KEM responder waiting for TURN-FIN is covered by LockTimeout.

| Parameter | Default | Rule |
| --- | --- | --- |
| TurnInterval | 30 s | scheduled rekey |
| LockTimeout | 10 s | a started turn completes or aborts within it |
| MaxUnconfirmedAge | 60 s | the current epoch is confirmed or aborts within it |
| MaxUnconfirmedRecords | 100,000 | data records per direction per unconfirmed epoch |
| **[v0.2]** MaxPendingBytes | 64 MiB | received data held (tentative + unread); exceeding it aborts with RecordBound; senders keep unconfirmed data below half of it |
| **[v0.2]** MaxQueuedBytes | 8 MiB | application data in the send queue; `Send` blocks (control records exempt) |
| **[v0.2]** MaxPeerTurnRate | 50 /s | §5.6 |
| LC-6 | | TurnInterval + LockTimeout < MaxUnconfirmedAge (enforced) |

TamperDetected and AuthFailure are protocol-reported anomaly categories, not independent proof of compromise or attribution; timeouts, protocol violations and resource bounds do not establish tampering.

## 7. Application contract (commit-on-confirm)

- Received data is **tentative** until its epoch is confirmed; `Recv` releases only confirmed data, in order.
- On any abort, tentative data is discarded and never released.
- The application must keep calling `Recv`: unread confirmed data counts toward MaxPendingBytes.
- Irreversible, latency-critical actions need application-level authorisation in addition (see Note 17, H05).

## 8. Security goals and assumptions (informal)

G1 forward secrecy; G2 post-compromise secrecy after a clean turn; G3 no silent hijack (signed mode); G4 retrospective transcript integrity; G5 KEM-break resilience; G6 bounded exposure.

Assumptions: ML-KEM-768 IND-CCA; X25519 gap-DH (classical only); HMAC-SHA-256 as a PRF and, **[v0.2]** for the nested schedule, as a dual-PRF with uniform 32-byte keys (§5.3), replacing CONCAT-PRF; SHA-256 collision resistance; AES-256-GCM; cSHAKE256 as a PRG (ideal permutation); Ed25519 EUF-CMA (classical); **[v0.2]** ML-DSA-65 EUF-CMA when the composite profile is used. See docs/RESEARCH.md for the status of each.

Note 22 (AXIOM II) rejects universal non-degradation relative to TLS alone. Its narrower NDP-1 is unchecked and conditional on the baseline network model, exporter independence, the TLS record layer, length and scheduling assumptions, and separate signing domains. Availability and deniability have documented costs; optional ECHO-R being disabled does not remove signed transcript commitments. No unconditional authenticated agreement or quantum recovery theorem is established. RoAA remains a candidate for review, not a change to this version's wire protocol.

## 9. Versioning

The record version byte is 2 for v0.2; ALPN carries the profile. Incompatible changes MUST change both. Known-answer vectors for §4 and §5.3 are in `fk1/testdata/kdf_nested_v3.json`. They were generated by this implementation and have not been checked by a second one.
