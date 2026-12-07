# Release integrity and authenticity

The SDK asset manifest lists SHA-256 digests of the three downloadable developer packages. Hashes detect corruption, but a manifest downloaded from the same untrusted source is not proof of authenticity.

## Published v0.1.1: unsigned release

The published v0.1.1 release contains three SDK packages and `SHA256SUMS.txt`. It does not contain a publisher signature or a publisher signing key. Download the files from the [official release page](https://github.com/claytonralph/Eva-Galaxy-FK01/releases/tag/v0.1.1). In the download directory, compare all three package digests with the manifest.

Linux:

```sh
sha256sum -c SHA256SUMS.txt
```

Windows PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 -Path .\EVA-FK1-Master-SDK-v0.1.1.zip, .\EVA-FK1-Go-Library-v0.1.1.zip, .\eva_fk1-0.1.1-py3-none-any.whl
Get-Content .\SHA256SUMS.txt
```

Compare each filename and full hexadecimal digest. Stop if a file is missing or any digest differs. The manifest provides integrity checking against the expected hashes, not independent proof of publisher identity. The signature verifier must not be used to claim that v0.1.1 is signed.

## Future signed releases only

For a signed release, obtain `SHA256SUMS.txt`, `SHA256SUMS.txt.asc`, `RELEASE-SIGNING-KEY.asc` and all three packages. Obtain the maintainer's full OpenPGP signing key fingerprint independently of the download (for example via a separately authenticated maintainer channel). Do not trust a fingerprint merely because it is included alongside the downloads. Use the accompanying verification script with Python 3 and GnuPG 2.4 or newer:

```text
python tools/verify_release.py /path/to/downloads FULL_TRUSTED_FINGERPRINT
```

The verifier uses a temporary keyring, requires a valid signature from the pinned primary key, then checks the exact three expected asset names and SHA-256 digests. It exits nonzero on any failure. A valid signature authenticates the manifest against the chosen key; it does not certify the cryptographic implementation, the build environment, or the absence of vulnerabilities. OpenPGP release signing is distinct from FK-1 protocol authentication and is not asserted to be post-quantum secure.

Only an owner-generated signing key is appropriate for a published release. Keep its private material outside the repository and release kit. Publish its fingerprint through an independently authenticated channel and retain a protected backup and revocation certificate. Do not silently replace published assets under an existing version.
