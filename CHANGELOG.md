# Changelog

## 0.1.2 (Go maintenance candidate and Python source synchronisation)

- Corrected historical Go package comments to distinguish selectable core KDF suites from the transport's nested SHA-256 schedule, real ML-DSA-65 support on Go 1.27 and explicit LOCK-S profiles. No Go executable statements, protocol constants or defaults changed.
- Synchronised Python packaging and source metadata with the published v0.1.2 source bundle. The existing Go and Master SDK v0.1.1 tags and assets remain unchanged. PyPI v0.1.2 requires the verified native SDK executables separately.
- Maintainer verified strict Twine checks, PyPI upload and fresh Windows installation and import. Independent security auditing remains outstanding.
- Fresh Linux qualification of the corrected Go source: 196 unique passing test entries with mandatory native signer execution, collected across separate runs after the full command reached its execution limit. Full build, static analysis and local consumer-module smoke test passed. See [maintenance qualification](docs/GO-MAINTENANCE-v0.1.2.md). Public proxy installation remains unverified.

## 0.1.1 (experimental packaging update)

- Consolidated the previously accepted Linux and Windows AMD64 executables and qualification evidence.
- Updated SDK version metadata, rebuilt the Python wheel and prepared optional owner-controlled release signing for future use. The published v0.1.1 release is unsigned and provides SHA-256 checksums. No changes to protocol logic or native executables.
- Preserves the published v0.1.0 tag and assets. macOS runtime and independent security audit remain outstanding.

## 0.1.0 (experimental SDK packaging candidate)

- Relocated the Go module and internal imports to the dedicated developer repository; declared the inherited Go 1.27.3 target.
- Included original protocol/transport source, public fixtures and canonical v0.3 documentation.
- Fixed the Python public secret-file helper's package-relative import and added a regression test.
- Added developer guidance and private reporting instructions.
- Preserved original native executable hashes and licence attribution. No protocol algorithm, wire format, security profile or verification policy was changed.
- Native Linux and Windows AMD64 signer-enabled qualification has now passed. The Python adapter passed on both platforms. macOS cross-compilation passed; native runtime remains unqualified. ABSOLUTE SDK IV consolidates the exact accepted binaries and unchanged wheel, updates documentation and keeps historical rebuild archives and raw logs in owner-only material. Independent security and redistribution review remain open.
