# Go SDK v0.1.2 maintenance candidate

## Scope

The proposed Go v0.1.2 tag covers comment corrections and Python source synchronisation already committed at `beeceab01d5e9dd0b491730a7e0d48585dadb740`. There are no changes to executable Go statements, protocol constants, algorithms, wire formats, or verification defaults. The Master SDK v0.1.1 and Python PyPI v0.1.2 are separate distributions. No replacement of published assets is intended.

## Local qualification

7 December 2026; Go 1.27.3, Linux AMD64. The locally reconstructed source was matched against the live Git tree for `cmd/`, `evagalaxy/`, `fk1/`, `internal/`, `evidence/`, `examples/` and `go.mod` before testing. The signer was built from this source and `EVA_REQUIRE_NATIVE=1` was set along with its executable path.

| Check | Result |
| --- | --- |
| Full Go build | Passed |
| Go vet | Passed |
| Local consumer-module example (local replace) | Passed |
| FK-1 test entries | 79 passed |
| Transport test entries | 90 passed |
| Command and internal test entries | 27 passed |
| Total unique passing test/subtest/fuzz-seed entries | 196 |
| Recorded test failure or skip entries in reconciled runs | 0 |

The initial full test invocations hit the execution environment's command time limit. The second partial run recorded 170 passes; a separate remaining-test run recorded 24 passes and an APEX subtest run recorded two passes. Reconciliation by package and test name found 196 unique passing entries, with no started test left unresolved. This is aggregate qualification, not a single uninterrupted successful full-suite invocation. No test was disabled. The two command packages with no tests are not counted as passing test entries.

## Open checks

The environment could not resolve the public Go proxy. Actual remote module retrieval and compilation from a fresh consumer module without a local replace remain unverified. Fresh Windows testing was not performed for this maintenance candidate. Previous Windows qualification applies to its unchanged executable code within the recorded scope. Independent security review and macOS native runtime qualification remain outstanding.

## Publication

A new immutable-in-practice semantic-version tag is required to expose the corrected Go comments on pkg.go.dev. Preserve v0.1.0 and v0.1.1. Do not overwrite any existing published tag or assets. The existing Master SDK archives remain at v0.1.1; the Python adapter is independently published on PyPI as v0.1.2.
