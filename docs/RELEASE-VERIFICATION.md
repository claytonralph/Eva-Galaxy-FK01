# ABSOLUTE SDK IV | Release qualification record

7 December 2026 | SDK v0.1.0 experimental release candidate

## Evidence and scope

Consolidated from ABSOLUTE SDK I (Linux) and ABSOLUTE SDK III (Windows), not a new native execution run. Linux test JSON and Windows test logs were counted again; exit codes, manifest bindings and release executable hashes were checked against the supplied archives. The Windows result is a maintainer-supplied native run, not an independently witnessed machine execution.

| Qualification | Linux AMD64 | Windows AMD64 |
| --- | --- | --- |
| Passing Go test/subtest/fuzz-seed entries | 196 | 192 |
| Failed or skipped test entries | 0 | 0 |
| Go test packages passed | 7 | 7 |
| Mandatory native signer | Enabled | Enabled |
| Python unit tests | 23/23 | 23/23 |
| Session profiles (LOCK-S, LOCK-S-APEX) | 2/2 | 2/2 |
| Chat profiles (bidirectional text and 153,000-byte file) | 2/2 | 2/2 |
| Original native executable SHA-256 reproducibility | 4/4 | 4/4 |

Linux used Go 1.27.3 and Python 3.13.5. Windows used Go 1.27.3 cross-compiled test executables and Python 3.14.3 on native AMD64 Windows. The platform-specific Go test counts are not required to be identical. Both runtime suites exercised disposable identities on loopback only. The first Windows run failed because four ECHO fixtures were absent; the corrected kit passed all ten acceptance stages. No test was disabled to achieve the pass.

The shipped wheel is byte-identical to the tested wheel. Its RECORD hashes, engine hash pins, source files and separate bridge manifests were verified. The Go and Python source code is unchanged in this consolidation. The original pinned native builds are distinct from builds of the relocated Go module.

macOS AMD64 and ARM64 Go cross-compilation previously passed, but native runtime testing, platform-specific binary pins and packaging remain open. No macOS support is claimed. No internet-scale, independent security audit or production security certification is claimed. The research limitations and open proof obligations remain binding. The owner reports private vulnerability reporting is enabled; this setting has not been independently rechecked. The tag and remote module resolution are not yet verified.

## Remaining publication decisions

Owner approval of redistribution and public disclosure is required. Native binaries include Apache 2.0 and Go licence/patent notices. An inventory is provided, not legal certification. Full historical source archives and raw logs are withheld from the public Master SDK by default; exact provenance hashes are included. The owner retains original sources and rebuild drivers. Confirm the provenance release policy before publishing. Release assets are not code-signed; SHA-256 manifests detect changes against trusted digests, not publisher identity. No remote modification or GitHub computation was performed.

The unchanged wheel embeds its original pre-Windows README text in package metadata. That historical text still describes Windows qualification as outstanding; the current platform status is recorded here and in the consolidated qualification record. The wheel was deliberately not rebuilt so its accepted SHA-256 remains identical.

## v0.1.1 packaging update

The preceding record describes the historical v0.1.0 candidate, not a new native run. v0.1.1 changes package version metadata, documentation and wheel packaging only. All eight native binary hashes and Go source files remain identical. Python runtime source is unchanged except `__version__`. The new wheel is not byte-identical to the accepted v0.1.0 wheel. Fresh local Python regression and installation checks are recorded in the publication kit. Windows v0.1.1 wheel installation was not rerun.

## Publication status (7 December 2026)

GitHub confirms v0.1.1 is published, with all three SDK packages and the SHA-256 manifest uploaded. The tag points to `04bb6cddec2997de07b8ba2b878cfab23bbb9026`. The release is unsigned; publisher signing remains future work. Remote Go module resolution and independent security review remain outstanding. This documentation correction does not change the tagged source or published assets.
