# EVA-GALAXY FK-1 Python SDK

**Experimental developer adapter | Dr. Ralph Clayton | VTM Labs**

`eva-fk1` is the Python adapter for the EVA-GALAXY Flying Key (FK-1) research framework. It exposes the existing native engine and chat interfaces, including explicit identity checks and authenticated application confirmation. It is not a standalone Python cryptographic implementation.

## Installation

Requires Python 3.12 or newer. In an isolated Python environment:

```sh
python -m pip install eva-fk1==0.1.2
```

The package contains Python source only. The native engine must be obtained separately:

1. Download `EVA-FK1-Master-SDK-v0.1.1.zip` from the [official SDK release](https://github.com/claytonralph/Eva-Galaxy-FK01/releases/tag/v0.1.1).
2. Compare its SHA-256 digest with the published manifest. The release is unsigned; hashes alone do not authenticate the publisher.
3. Extract the archive and select `native/windows-amd64/` or `native/linux-amd64/` as appropriate. Preserve Linux executable permissions. Do not bypass executable verification.

The original Windows AMD64 and Linux AMD64 native executables passed laboratory runtime acceptance. macOS runtime support is not qualified. The wheel is platform-independent Python code, but usable native runtimes are limited to those two platforms.

## First import

```python
from pathlib import Path
import eva_fk1
from eva_fk1 import Session, Chat, verified_engine, bridge_path

print(eva_fk1.__version__)
# Replace this with the actual extracted SDK directory on your computer.
native = Path("/absolute/path/to/master-sdk/native/linux-amd64")
verified_engine(native)
bridge_path(native)
session = Session(native)
chat = Chat(native)
```

On Windows use the absolute path to the `native/windows-amd64` directory. This example verifies the native files and constructs controllers; it does not initiate a network connection or establish an encrypted session.

Other public interfaces include `Contacts`, `file_message` and `create_secret_file`. See the [developer API documentation](https://github.com/claytonralph/Eva-Galaxy-FK01/blob/main/docs/DEVELOPER-API.md) and [security policy](https://github.com/claytonralph/Eva-Galaxy-FK01/blob/main/SECURITY.md).

## Version and qualification

Version 0.1.2 is a Python packaging and documentation update based on the published SDK v0.1.1. Runtime source is unchanged apart from the exported version string. No native executables are bundled or modified. Prior native acceptance applies to the unchanged native components, not to a newly executed cross-platform test of this wheel. No external Python runtime dependencies are declared.

## Security limitations

Experimental research software for controlled evaluation with synthetic data and disposable identities. Independent security auditing and production qualification remain outstanding. API stability is not promised. Preserve native hash checks, peer identity verification and all confirmation rules.

## Licence and links

Apache License 2.0; original attribution and NOTICE are preserved. See the [SDK repository](https://github.com/claytonralph/Eva-Galaxy-FK01) and [desktop application](https://github.com/claytonralph/Eva-Galaxy).
