# Application acceptance | batch 16

The ordinary server remains continuous by default. For a controlled local exercise, `server -sessions N` accepts N successful connections, stops accepting new ones, waits for the accepted handlers to end, and prints a local count. Rejected setup attempts do not count. The option is a finite-session lifecycle convenience, not a concurrency limit, timeout or proof of delivery. It can wait indefinitely if an accepted peer does not finish. It does not replace the proposed LOCK-S acceptance contract.

Run with Python 3.11 or newer and a locally built executable. The harness generates disposable identities and sends only public sample text over loopback. For example:

```text
python tools/application-acceptance.py PATH_TO_EXECUTABLE --protected --sessions 4 --count 96 --expected-sha256 EXPECTED_BINARY_DIGEST
```

Use an independently obtained executable digest when checking a build. The script verifies ordered replies, negotiated profiles, local outcome counts, and successful client and server exits. Defaults remain one session and 12 messages (48 with `--protected`). It exercises classical, composite and APEX profiles. The optional protected test stores the disposable unlock keys alongside the identities for test convenience only; real storage keys require separate protection. Use a trusted temporary directory. Temporary deletion is not secure erasure.

The harness runs on Linux and is intended for Windows with an appropriate Python installation and native executable. Native Windows operation, ACL protection and independent executable provenance remain unverified. Results establish bounded functional behaviour, not production readiness, signer isolation, authenticated agreement or sustained throughput.

## Batch 17: executable identity and structured report

Use `evagalaxy version -json` to identify the implemented protocol and confirmation mode. The ABSOLUTE 04 baseline reports `eva-galaxy/0.2`, `legacy-mac`, `in-process` signing and optional encrypted-file storage. It does not implement LOCK-S or signer isolation. The capability report is self-reported metadata, not attestation or evidence of security.

Run `python tools/application-acceptance.py PATH --protected --count 32 --sessions 2 --expected-sha256 SHA256 --report NEW.json` using Python 3.11 or newer. Omit `--protected` for plaintext disposable identities. The harness uses loopback peers and synthetic sample text; it checks the reported build profile, exact ordered replies and client/server exit outcomes. The report is created only after all profiles complete successfully, and an existing report is never overwritten. Each client duration includes process startup, handshake, application exchange and shutdown; it is not a measurement of cryptographic rekey latency. Record the executable hash independently before testing. The report is unsigned and cannot establish provenance independently.

The JSON report allows comparison of functional outcomes from native Linux and Windows runs. Cross-compilation alone is not native acceptance. Future incompatible protocol candidates require their own capability metadata and acceptance profile expectations rather than reusing v0.2 claims.
