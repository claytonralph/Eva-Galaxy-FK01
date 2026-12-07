# Release verification | 7 December 2026

## Current packaging pass

- Input archives CRC checked; 160 master manifest entries, 112 Go manifest entries and four native binary manifest entries verified. The standalone Go archive matched every corresponding master Go file; the original standalone wheel was byte-identical to the embedded wheel.
- Original source-review archive: 152 manifest entries verified.
- Migrated the Go import namespace to `github.com/claytonralph/Eva-Galaxy-FK01` and set the inherited compiler target to Go 1.27.3. No cryptographic logic was intentionally modified.
- All 101 Go files parsed successfully using the available Go 1.23.2 `gofmt` parser. This does not type-check or compile them.
- Fresh Go test attempt blocked: `go.mod requires go >= 1.27.3 (running go 1.23.2; GOTOOLCHAIN=local)`. Native compilation, `go vet`, external import execution, signer-enabled tests and remote module resolution after tagging remain outstanding for the migrated module.
- Python wheel rebuilt without network dependencies, installed in a clean Python 3.13.5 virtual environment, and passed 23/23 tests on Linux, including the corrected public secret-file helper and original native hash checks. Native code was not rebuilt or executed in an end-to-end communications run. Windows and macOS not qualified.
- Original four Linux AMD64 executables and their original SHA-256 pins preserved unchanged. They are historical qualified builds of the original namespace, not builds of the migrated source. Never bypass hash verification to use newly rebuilt executables.
- No remote repository modification or package registry publication occurred.

## Historical evidence (not a fresh result)

Original SDK reported 188 passing Go test/subtest/fuzz-seed entries, six skipped signer-dependent tests, 22 Python adapter tests, four reproduced native executables and successful local external import, vet and module verification. Its full signer-enabled run was interrupted; two targeted signer-dependent tests passed. Original logs and manifests are retained in the Master SDK under `evidence/`. See [original SDK report](historical/MASTER-SDK-README.md).

## Release gates still open

Use the required compiler to rerun Go tests, vet, library compilation, external import and signer-enabled acceptance. Verify compiler provenance, third-party redistribution requirements, private vulnerability reporting and signed release/asset integrity before public distribution. Review the historical evidence and source archive for suitability for public disclosure. No production security certification or formal proof is asserted. The SDK is an experimental publication candidate.
