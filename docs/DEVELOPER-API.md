# Developer API overview

The SDK packages existing interfaces; API stability is not promised. Review source documentation and tests for the precise signatures and lifecycle constraints.

| Interface | Role |
| --- | --- |
| Go `fk1.Session` | Low-level protocol session; not an application delivery boundary. |
| Go `evagalaxy.Conn` | Higher-level transport connection; review confirmed delivery and close semantics. |
| Python `verified_engine(directory)` | Verifies the pinned native engine and signer hashes. |
| Python `bridge_path(directory)` | Resolves and verifies the native chat bridge. |
| Python `Session(directory)` | Engine subprocess controller. |
| Python `Chat(directory)` | Chat bridge controller. |
| Python `Contacts` | Existing contacts interface. |
| Python `create_secret_file(directory, secret)` | Creates a separate new secret file through existing platform protection checks. |

The Go example checks imports and type availability only. The Python quick start constructs controllers without initiating network activity. Read [SPEC-v03.md](SPEC-v03.md), [INSTALL-v03.md](INSTALL-v03.md), and the package source before use. Native outputs built from the relocated module are not automatically compatible with the Python wheel's original hash pins.
