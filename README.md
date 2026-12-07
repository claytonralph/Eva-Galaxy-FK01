# EVA-GALAXY FK-1 | Developer SDK

**Version 0.1.0 · Experimental research software · VTM Labs**

EVA-GALAXY FK-1 (Flying Key) is an experimental authenticated communications research framework. Its v0.3 application profile uses TLS 1.3, X25519MLKEM768, dual-KEM key renewal and signed epoch confirmation. The optional APEX profile selects experimental ML-DSA opening authentication. FK-1 is not a replacement for TLS and is not certified for production use.

This repository is the developer distribution, separate from the [EVA-GALAXY desktop application](https://github.com/claytonralph/Eva-Galaxy). It provides a native Go library and a Python adapter for independently verified native executables.

> **Research only:** use disposable identities and synthetic data. Independent professional security review and checked proofs remain outstanding. See [SECURITY.md](SECURITY.md).

## Choose your package

| Package | Contents |
| --- | --- |
| Go library | `fk1/`, `evagalaxy/`, command sources, internal packages and tests |
| Python adapter | `python/`, installable wheel in release assets; not an independent cryptographic engine |
| Master SDK | Go library, Python adapter, original verified Linux AMD64 native executables, historical evidence and source provenance |

Download assets from [GitHub Releases](https://github.com/claytonralph/Eva-Galaxy-FK01/releases) once the maintainer has published v0.1.0. Check the asset SHA-256 manifest through a trusted channel.

## Go quick start

The supported compiler target inherited from the source SDK is Go 1.27.3. The repository namespace has been migrated, but compilation with that compiler and remote module resolution have not yet been rerun. No claim is made that the toolchain is installed on your machine.

```sh
git clone https://github.com/claytonralph/Eva-Galaxy-FK01.git
cd Eva-Galaxy-FK01
go version
go test -count=1 ./...
go vet ./...
go build ./fk1 ./evagalaxy
```

Once the v0.1.0 tag is published and qualified, the intended consumer installation command is:

```sh
go get github.com/claytonralph/Eva-Galaxy-FK01@v0.1.0
```

Use the local import smoke test before integrating:

```sh
cd examples/go-import
go test -count=1 ./...
```

The `evagalaxy` package is the higher-level transport; `fk1` exposes the research protocol core. A raw session or tentative delivery is not an application acceptance API. Read the [v0.3 application contract](docs/SPEC-v03.md) and [security limitations](docs/SECURITY-v03.md). Legacy v0.2 command/profile sources are retained for research and regression coverage, not promoted as a production interface.

## Python quick start

Requires Python 3.12 or newer. In a terminal, create an isolated environment and install the wheel downloaded from the release:

```sh
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --no-deps --no-index eva_fk1-0.1.0-py3-none-any.whl
python -c "import eva_fk1; print(eva_fk1.__version__)"
```

The wheel contains Python code only. It does not contain a native engine. Extract the Master SDK and explicitly select its `native/linux-amd64/` directory on Linux AMD64. Preserve executable permissions. Native files are the original hash-pinned builds, **not** rebuilt outputs of the migrated Go namespace. Do not bypass executable hash verification. Windows and macOS native SDK compatibility has not been qualified for this release.

```python
from pathlib import Path
from eva_fk1 import Session, Chat, verified_engine, bridge_path

native = Path("/absolute/path/to/master-sdk/native/linux-amd64")
verified_engine(native)
bridge_path(native)
session = Session(native)
chat = Chat(native)
```

This verifies native files and constructs controllers; it does not connect to a peer or establish an encrypted session. Read [Python adapter documentation](python/README.md) and [developer API overview](docs/DEVELOPER-API.md).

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

See [verification record](docs/RELEASE-VERIFICATION.md) for this packaging pass and the original source SDK evidence in the Master SDK. Original test results do not certify the migrated Go build. No new security guarantee, protocol version or production release is asserted.

## Research and licensing

Source software is distributed under [Apache License 2.0](LICENSE). Original [NOTICE](NOTICE) attribution is retained. The SDK publication is by VTM Labs; this does not change original copyright ownership or separately licensed research materials. The original source-review archive and its evidence remain historical. See [third-party and provenance notes](docs/PROVENANCE.md).

## Security reporting

Please use the repository's private vulnerability reporting feature if enabled; see [SECURITY.md](SECURITY.md). Do not publish sensitive keys, data or exploit reproductions in public issues.
