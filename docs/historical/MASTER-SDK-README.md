# EVA-GALAXY FK-1 | Developer SDK 0.1.0
VTM Labs | Experimental research packaging | 6 December 2026

## Contents
- `go/`: standalone, locally importable Go source module, original maintenance-B engine.
- `python/`: source and installable wheel `eva_fk1-0.1.0-py3-none-any.whl`. This is a subprocess adapter, not an independent Python implementation of cryptography.
- `native/linux-amd64/`: four byte-identical reproduced published native executables and checksum records.
- `examples/go-import/`: external import smoke test.
- `evidence/`: actual build, regression and verification logs.
- `provenance/`: original complete source-review archive, untouched.

## Go
Use Go 1.27.3. The source retains its original module declaration. In a separate consumer module use a local `replace github.com/umbra-novus-labs/eva-galaxy => /absolute/path/to/SDK/go` and require `github.com/umbra-novus-labs/eva-galaxy v0.0.0` as a local placeholder, not a released version. See examples/go-import/go.mod. Run `go test` in that example. The SDK packaging version is not a new protocol version.

## Python
From this directory, in a Python 3.12+ virtual environment, install with `python -m pip install --no-deps --no-index python/dist/eva_fk1-0.1.0-py3-none-any.whl`. The wheel is platform-independent Python code; it does not contain native executables. Use a compatible, independently verified native bundle. On Linux AMD64, the included native files must have executable permissions (restore these if your unzip utility removes them). The original adapters retain their existing hash and identity checks; do not disable them. `import eva_fk1` exposes Session, Chat, Contacts and verification helpers. Explicit native directory selection is required. No network activity occurs merely by importing or constructing the controllers. See python/README.md.

## Verification and limitations
- Source review SHA-256 matches the published manifest: 198078c450f2fceaef10c563996e5649dea521115dae5ee5477243b35f5667ee. 152 outer manifest entries and 514 maintenance-B entries verified. Original driver preflight verified canonical v0.3 513 files, maintenance B 514 files, and 24 qualified desktop blobs.
- All four Linux native tools matched the original accepted hashes in the supplied rebuild driver. No new full desktop build or physical interoperability test performed.
- Go default tests: 188 test/subtest/fuzz-seed PASS entries, six skipped signer-dependent tests; seven package passes and two packages with no tests. Source and SDK default runs both succeeded after restoring four original public fixture files omitted in the first SDK copy. Initial missing-fixture failures retained in evidence.
- Full signer-enabled run was interrupted before completion; partial log retained and not a complete pass. Two separately targeted signer-dependent tests passed, including 24 completed dual-KEM turns and 48 tentative-then-confirmed messages.
- Go vet, go mod verify, library compilation, external import test passed.
- Python wheel built, installed offline and passed 22 adapter tests, including native executable hash checks and controller construction. No new full end-to-end Python communications run or Windows/macOS build performed.
- Go compiler binary and source tarball fingerprints recorded; uploaded compiler provenance not independently authenticated against an official distribution signature. Compiler is not bundled.
- Original Go engine, transport and command source bytes are unchanged. Python adapter modifications are package-relative imports plus new package metadata and exports. The SDK has no new cryptographic implementation. No production security certification or formal proof. Original license/notice and separate research licensing remain intact. Third-party redistribution obligations remain subject to review.
- No GitHub modifications or package registry publication.

Use the immutable source archive as the authoritative baseline for GEMINI FK-2. This kit is for controlled research using synthetic data, not for protecting sensitive communications.
