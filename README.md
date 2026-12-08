# EVA-GALAXY FK-1 | Developer SDK

**Master SDK v0.1.1 · Go library v0.1.2 · Python adapter on PyPI v0.1.2 · Experimental research software · VTM Labs**

[![PyPI version](https://img.shields.io/pypi/v/eva-fk1)](https://pypi.org/project/eva-fk1/) [![Go Reference: FK-1](https://pkg.go.dev/badge/github.com/claytonralph/Eva-Galaxy-FK01/fk1.svg)](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01/fk1) [![Go Reference: transport](https://pkg.go.dev/badge/github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy.svg)](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01/evagalaxy)

EVA-GALAXY FK-1 (Flying Key) is an experimental authenticated communications research framework. Its v0.3 application profile uses TLS 1.3, X25519MLKEM768, dual-KEM key renewal and signed epoch confirmation. The optional APEX profile selects experimental ML-DSA opening authentication. FK-1 is not a replacement for TLS and is not certified for production use.

This repository is the developer distribution, separate from the [EVA-GALAXY desktop application](https://github.com/claytonralph/Eva-Galaxy). It provides a native Go library and a Python adapter for independently verified native executables.

> **Research only:** use disposable identities and synthetic data. Independent professional security review and checked proofs remain outstanding. See [SECURITY.md](SECURITY.md).

## Original Architecture, Invention and Authorship

Flying Key (FK-1) is an original experimental post-quantum cryptographic architecture invented, designed and developed by **Dr. Ralph Clayton, VTM Labs**.

FK-1 introduces a proposed protocol-level composition of continuous directional key evolution, recurring hybrid key renewal and authenticated application agreement through its three architectural pillars:

- **TRAJECTORY:** Continuous directional cryptographic key evolution.
- **TURN:** Recurring hybrid key renewal through post-quantum and classical cryptographic contributions.
- **LOCK-S:** Authenticated transcript agreement and application acceptance.

The original FK-1 architecture is documented in the technical white paper published on 4 December 2026.

**EVA-GALAXY is the first known publicly documented software implementation of the Flying Key (FK-1) architecture**, publicly released on 5 December 2026. Its implementation is supported by publicly available source code, scientific publications, a native Go library and a Python SDK.

FK-1 builds upon established cryptographic primitives while introducing its own architectural composition and application-acceptance mechanism.

The originality of the specific FK-1 design is attributed to its creator, Dr. Ralph Clayton. Its scientific novelty relative to all prior research, mathematical security properties and production suitability remain subject to independent review.

### Scientific Publications and Software

- [Technical White Paper](https://zenodo.org/records/24844622)
- [Consolidated Scientific Research](https://zenodo.org/records/24853925)
- [EVA-GALAXY Official Implementation](https://github.com/claytonralph/Eva-Galaxy)
- [FK-1 Developer SDK](https://github.com/claytonralph/Eva-Galaxy-FK01)
- [Python SDK on PyPI](https://pypi.org/project/eva-fk1/)
- [Go Cryptographic Library](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01/fk1)

**Original architecture and invention: Dr. Ralph Clayton, VTM Labs.**

## Choose your package

| Package | Contents |
| --- | --- |
| Go library | [v0.1.2 source-only maintenance release](https://github.com/claytonralph/Eva-Galaxy-FK01/releases/tag/v0.1.2); `fk1/`, `evagalaxy/`, command sources, internal packages and tests |
| Python adapter | [PyPI v0.1.2](https://pypi.org/project/eva-fk1/0.1.2/); v0.1.2 source in `python/` and v0.1.1 wheel in GitHub release assets; not an independent cryptographic engine |
| Master SDK | Go library, Python adapter, verified Linux AMD64 and Windows AMD64 native executables, qualification summary and source provenance hashes |

Download the Master SDK and offline package assets from the [published v0.1.1 release](https://github.com/claytonralph/Eva-Galaxy-FK01/releases/tag/v0.1.1). This release is unsigned. Check the SHA-256 asset manifest using the [release integrity instructions](docs/RELEASE-AUTHENTICITY.md); checksums alone do not authenticate the publisher.

## Go quick start

[FK-1 core Go reference v0.1.2](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01@v0.1.2/fk1) · [EVA-GALAXY transport Go reference v0.1.2](https://pkg.go.dev/github.com/claytonralph/Eva-Galaxy-FK01@v0.1.2/evagalaxy)

The [Go v0.1.2 maintenance release](https://github.com/claytonralph/Eva-Galaxy-FK01/releases/tag/v0.1.2) is published and corrects historical API comments without changing executable Go logic. Both packages were previously indexed at v0.1.1; indexing of v0.1.2 and installation through the public module proxy remain independently unverified. Consult the current SDK security and application-contract documentation before selecting a profile.

The supported compiler target inherited from the source SDK is Go 1.27.3. The migrated module builds and passes mandatory signer-enabled tests with that compiler. The v0.1.2 tag is published; see the [maintenance qualification record](docs/GO-MAINTENANCE-v0.1.2.md). Remote module resolution has not been independently retested. No claim is made that the toolchain is installed on your machine.

```sh
git clone https://github.com/claytonralph/Eva-Galaxy-FK01.git
cd Eva-Galaxy-FK01
go version
go test -count=1 ./...
go vet ./...
go build ./fk1 ./evagalaxy
```

The consumer installation command for the published v0.1.2 tag is (remote module resolution has not been independently retested):

```sh
go get github.com/claytonralph/Eva-Galaxy-FK01@v0.1.2
```

Use the local import smoke test before integrating:

```sh
cd examples/go-import
go test -count=1 ./...
```

The `evagalaxy` package is the higher-level transport; `fk1` exposes the research protocol core. A raw session or tentative delivery is not an application acceptance API. Read the [v0.3 application contract](docs/SPEC-v03.md) and [security limitations](docs/SECURITY-v03.md). Legacy v0.2 command/profile sources are retained for research and regression coverage, not promoted as a production interface.

## Python quick start

Requires Python 3.12 or newer. The Python adapter is available on [PyPI](https://pypi.org/project/eva-fk1/). In a terminal, create an isolated environment and install the published v0.1.2 package:

```sh
python -m venv .venv
# Linux: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install eva-fk1==0.1.2
python -c "import eva_fk1; print(eva_fk1.__version__)"
```

The expected version is `0.1.2`. The maintainer verified a fresh public PyPI download, Windows installation and import. The GitHub v0.1.1 wheel remains available for offline installation; the Python source on main is synchronised with the v0.1.2 publication source bundle. The v0.1.1 tag remains unchanged. PyPI v0.1.2 is a packaging and metadata update, not a new native engine release.

The wheel contains Python code only. It does not contain a native engine. Download and extract the [Master SDK v0.1.1](https://github.com/claytonralph/Eva-Galaxy-FK01/releases/tag/v0.1.1) and select `native/linux-amd64/` on Linux AMD64 or `native/windows-amd64/` on Windows AMD64. Preserve executable permissions on Linux. Native files are original hash-pinned builds, **not** rebuilt outputs of the migrated Go namespace. Do not bypass executable hash verification. Both platforms passed native runtime acceptance. macOS Intel and Apple Silicon cross-compile only; no macOS native binaries or runtime support are included.

```python
from pathlib import Path
from eva_fk1 import Session, Chat, verified_engine, bridge_path

native = Path("/absolute/path/to/master-sdk/native/linux-amd64")
verified_engine(native)
bridge_path(native)
session = Session(native)
chat = Chat(native)
```

On Windows, set `native` to the absolute path of `native/windows-amd64/` instead. This verifies native files and constructs controllers; it does not connect to a peer or establish an encrypted session. Read [Python adapter documentation](python/README.md) and [developer API overview](docs/DEVELOPER-API.md).

## Repository guide

- `fk1/`: protocol core and research tests.
- `evagalaxy/`: higher-level transport, profile, identity and signer contracts.
- `cmd/`: native tools, including legacy research commands.
- `internal/`: internal support packages, not public SDK APIs.
- `python/`: adapter source, metadata and tests.
- `examples/`: local Go import example.
- `docs/`: protocol, historical evidence, security and developer notes.
- `evidence/echo-receipts/`: original public test fixtures.

## Verification

See [verification record](docs/RELEASE-VERIFICATION.md) for the qualification summary. Migrated-source qualification recorded 196 passing Go test entries on Linux and 192 on Windows with mandatory signer execution and no skipped test entries. Both platforms passed 23 Python unit tests and both local communication profiles. Eight original native binaries were separately reproduced byte-for-byte. Raw historical evidence is maintained separately by the owner. No new security guarantee, protocol version or production release is asserted.

## Support VTM Labs

If you believe in open-source software and equal access to technology for everyone, consider donating to VTM Labs.

Your donation will go directly towards cutting-edge research and the acquisition of laboratory hardware, helping us develop, test and improve open-source technology for the benefit of everyone.

### Cryptocurrency donations

| Cryptocurrency | Donation address |
| --- | --- |
| Zcash (ZEC) | `t1g4FKjmc4jxvVKZVRYesgHjzryFJx7SwPE` |
| Bitcoin (BTC) | `bc1qtwyqjs53ea3hfhnwer49zag5w6wnqezf3rljxp` |
| Litecoin (LTC) | `ltc1qhsjqh3lt6uvg6h7upx959rkml070yk7ul99f9m` |

Please use the corresponding native cryptocurrency network and verify the address before sending. Donations are entirely voluntary.

[Visit VTM Labs](https://vtmlabs.top/)

## Research and licensing

Source software is distributed under [Apache License 2.0](LICENSE). Original [NOTICE](NOTICE) attribution is retained. The SDK publication is by VTM Labs; this does not change original copyright ownership or separately licensed research materials. The historical native build provenance remains separate from the migrated module. See [third-party and provenance notes](docs/PROVENANCE.md).

## Security reporting

Please use the repository's private vulnerability reporting feature; see [SECURITY.md](SECURITY.md). Do not publish sensitive keys, data or exploit reproductions in public issues.

For v0.1.1 the wheel was rebuilt to update the package version and platform documentation only. The original native binaries and Python runtime logic are unchanged (except the exported version string). Previous native acceptance applies to the unchanged components; the rebuilt wheel has fresh local regression and installation checks.
