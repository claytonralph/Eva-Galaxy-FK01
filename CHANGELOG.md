# Changelog

## 0.1.0 (experimental SDK packaging candidate)

- Relocated the Go module and internal imports to the dedicated developer repository; declared the inherited Go 1.27.3 target.
- Included original protocol/transport source, public fixtures and canonical v0.3 documentation.
- Fixed the Python public secret-file helper's package-relative import and added a regression test.
- Added developer guidance and private reporting instructions.
- Preserved original native executable hashes and licence attribution. No protocol algorithm, wire format, security profile or verification policy was changed.
- Original source verification is historical; fresh native compilation and signer-enabled acceptance remain outstanding.
