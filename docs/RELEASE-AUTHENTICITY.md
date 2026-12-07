# Release authenticity

The SDK asset manifest lists SHA-256 digests of the three downloadable developer packages. Hashes detect corruption, but a manifest downloaded from the same untrusted source is not proof of authenticity.

For a signed release, obtain `SHA256SUMS.txt`, `SHA256SUMS.txt.asc`, `RELEASE-SIGNING-KEY.asc` and all three packages. Obtain the maintainer's full OpenPGP signing key fingerprint independently of the download (for example via a separately authenticated maintainer channel). Do not trust a fingerprint merely because it is included alongside the downloads. Use the accompanying verification script with Python 3 and GnuPG 2.4 or newer:

```text
python verify_release.py /path/to/downloads FULL_TRUSTED_FINGERPRINT
```

The verifier uses a temporary keyring, requires a valid signature from the pinned primary key, then checks the exact three expected asset names and SHA-256 digests. It exits nonzero on any failure. A valid signature authenticates the manifest against the chosen key; it does not certify the cryptographic implementation, the build environment, or the absence of vulnerabilities. OpenPGP release signing is distinct from FK-1 protocol authentication and is not asserted to be post-quantum secure.

Only an owner-generated signing key is appropriate for a published release. Keep its private material outside the repository and release kit. Publish its fingerprint through an independently authenticated channel and retain a protected backup and revocation certificate. Do not silently replace published assets under an existing version.
