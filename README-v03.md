# EVA-GALAXY v0.3 experimental application candidate

This is a research implementation, not an independently reviewed production security product. Use disposable identities and synthetic data. The pinned toolchain is Go 1.27.3. The historical v0.2 commands and frozen FK-1/HARDEN research sources are retained, not silently promoted.

Build from the verified canonical source snapshot:
```
go build -trimpath -buildvcs=false -o evagalaxy-v03 ./cmd/evagalaxy-v03
go build -trimpath -buildvcs=false -o eva-signerd ./cmd/eva-signerd
go build -trimpath -buildvcs=false -o echo-receipt-review ./cmd/echo-receipt-review
```
Windows: append .exe to the output names. Place the signer alongside the CLI, or explicitly select its verified executable path with -signer. Check the supplied SHA-256 manifest through a trusted channel. The manifest is not an independent signature or attestation.

See docs/INSTALL-v03.md, docs/SPEC-v03.md and docs/SECURITY-v03.md. Release label remains v0.3 experimental candidate until final acceptance and independent review status are documented.
