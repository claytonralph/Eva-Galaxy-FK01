# Source provenance and redistribution

Original uploaded Master SDK SHA-256: `33efc60ef6241f733faceafd3b60d7c50d84e966e4b70db6d9e50b9584664429`.

Original uploaded Go Library SHA-256: `e5e146a16af09f190b673f796e33de613898df554ea5fa7bce8620a09292e3ad`.

Original uploaded wheel SHA-256: `57b6f2d90f26090338466a9410033eb3eabe7b15724ca15c6f0cbeed4d265132`. The new wheel replaces that unreleased candidate and is not byte-identical to it.

Original source review SHA-256: `198078c450f2fceaef10c563996e5649dea521115dae5ee5477243b35f5667ee`. The full original source-review archive is retained in the maintainer’s original handover, not redistributed in the updated Master SDK. Exact pinned native source archives and their rebuild driver are included separately. Original historical logs and manifests describe the original build and must not be used as evidence of new Go compilation. The Go and Python original LICENSE/NOTICE files and native Go licence/patent notices are preserved where applicable.

Changes: Go module namespace, import statements and supported toolchain declaration; Python helper relative import, regression test; documentation and packaging. Original cryptographic source logic and native binary hash pins were not altered. Changed Go files carry modification notices.

## ABSOLUTE SDK IV distribution scope

The Master SDK includes both native AMD64 platforms, original licence and NOTICE files, the Go runtime licence and patent notice, and the unchanged tested wheel. The Go and Python projects declare no third-party runtime package dependencies. The GENESIS bridge source files in the exact pinned source archive have Apache-2.0 SPDX headers. The wheel contains the original Apache licence and NOTICE. The Go build uses the Go standard library; the Python build uses setuptools, which is not bundled as a runtime dependency. This inventory does not constitute a complete transitive legal audit of the compiler/runtime or a legal opinion.

To reduce accidental disclosure, the full historical rebuild archives, raw native qualification logs, and rebuild driver are kept in the owner-only area of the update kit, not attached to the public Master SDK. Exact archive hashes and accepted executable hashes remain in the public provenance record. The original source attribution is unchanged, and separately licensed research papers and unpublished material are not relicensed. Original Go documentation and public test fixtures remain in the Go library. The maintainer must approve redistribution of the source and binaries, including the bridge, and decide whether to publish a separately reviewed reproducibility source bundle. No independent audit, signed release or legal clearance is asserted.

## v0.1.1 update

The preceding record is historical. The v0.1.1 wheel is rebuilt with updated version metadata and README; executable hashes and runtime logic are unchanged. The published v0.1.1 release provides a SHA-256 manifest but no publisher signature. Owner-controlled signing remains future work; neither published version is being replaced. Historical evidence remains separately retained.
