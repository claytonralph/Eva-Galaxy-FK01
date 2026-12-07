# EVA-FK1 Go research library | SDK 0.1.0

Original FK-1 v0.3.0 maintenance-B Go sources, unchanged. Historical module: `github.com/umbra-novus-labs/eva-galaxy`. Use Go 1.27.3, the pinned native compiler. The original go.mod minimum declaration is not the supported SDK compiler target. No new module namespace or remote tag is claimed. Use a local `replace` directive in consumer projects. Packages `fk1` and `evagalaxy` expose the existing protocol core and transport. Internal modules, native command sources, and the original public ECHO receipt fixtures are included to retain original tests. No active historical CI workflows are included in this Go tree. The original LICENSE and NOTICE are preserved.

```sh
GOTOOLCHAIN=local GOPROXY=off go test -count=1 ./...
GOTOOLCHAIN=local GOPROXY=off go vet ./...
GOTOOLCHAIN=local GOPROXY=off go build ./fk1 ./evagalaxy
```

This is the original experimental protocol, not an independently reviewed production library. Use disposable identities and synthetic research data only. Raw FK-1 session configuration and tentative deliveries are not an application acceptance API; review the original specification and the existing higher-level transport, profile and identity contracts before integration. No API stability or formal security guarantee is asserted.
