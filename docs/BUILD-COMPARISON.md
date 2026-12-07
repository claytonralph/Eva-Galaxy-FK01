# Reproducible build comparison

Run `python tools/reproducible-build.py --go /path/to/go --report build-comparison.json` from the reconstructed source. Use the pinned Go 1.27.3 compiler and Python 3.11 or later. The script builds the application and offline reviewer for Linux and Windows amd64 from two independent temporary source directories, with network module fetching disabled and paths trimmed. It compares SHA-256 digests, writes a new JSON report without replacing an existing report, and returns failure if any comparison differs.

This tests reproducibility within one host and compiler environment, not compiler authenticity, independent rebuilds by another party, native Windows operation or security assurance. The report identifies the compiler binary by its digest but does not authenticate it. Temporary build outputs are discarded. Use independently verified source and toolchain provenance before distribution.
