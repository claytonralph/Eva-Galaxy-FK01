# Security policy

## Supported scope

SDK v0.1.1 is experimental, intended for research with synthetic data and disposable identities. There is no production security support or independent certification. The original research limitations and negative findings remain binding. Review [the v0.3 security boundary](docs/SECURITY-v03.md), [application contract](docs/SPEC-v03.md) and [historical v0.2 policy](docs/historical/SECURITY.md) for their respective protocol lines.

## Private reporting

Use [GitHub private vulnerability reporting](https://github.com/claytonralph/Eva-Galaxy-FK01/security/advisories/new) if the maintainer has enabled it. If it is unavailable, contact the repository owner privately to arrange a reporting channel; do not disclose the vulnerability or confidential material in a public issue. Include the affected SDK version or commit, platform and a concise description, using synthetic data. No response-time guarantee is asserted. The maintainer must enable and verify private reporting before the public release.

## Limitations

Do not treat signed confirmation as proof of remote application processing or a compromised endpoint as trustworthy. Key recovery requires appropriate uncompromised inputs. Additional signing, buffering and signer dependencies introduce availability and latency costs; transferable signatures reduce deniability. No guaranteed memory erasure, universal non-degradation, formal security proof or quantum-security certification is asserted. ECHO-R is optional and is not proof of complete history, real-world identity or fair exchange. Preserve native hash checks and all identity and confirmation rules.
