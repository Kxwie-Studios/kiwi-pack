# Changelog

## v1.1.0

- Added pure-Rust LZ4-HC compressor (`--level fast|hc`, defaulting to `hc`), faster incompressible step acceleration in LZ4-Fast, per-section raw bypass (`SEC_FLAG_STORED`) to prevent high-entropy section expansion, and strict OOM/bounds hardening in both Rust and x64 stub decoders.
- Added lossless overlay and inter-section gap preservation (`ext_meta` patches) so `unpack` and `verify` stay bit-for-bit exact on signed or overlay-bearing binaries, plus runtime overlay forwarding (`--keep-overlay` / `--no-overlay`).
- Added selective Win32 resource preservation (`.kiwipr` `R--` section retaining `RT_ICON`, `RT_GROUP_ICON`, `RT_VERSION`, and `RT_MANIFEST`) and outer static TLS bridging (`IMAGE_TLS_DIRECTORY64` template + runtime TLS index copy).
- Fixed `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` stripping, non-ASLR binary handling (no forced `DYNAMIC_BASE` when relocations are stripped), `RawSize > VirtualSize` section clamping, `NumberOfRvaAndSizes < 16` bounds, odd `e_lfanew` PE checksum, COFF symbol pointer cleanup, `VirtualProtect` failure check, and null import descriptor checks in the stub.
- Added `kiwi-pack diff <orig.exe> <packed.exe> [--json]`, strict CLI validation (`--no-expand`, `--force`, `--verify`, `verify --json`), and an upgraded obsidian-graphite HTML report with a virtual address layout map, `pe-lens` triage badge, and preserved feature indicators.

## v1.0.0

- Initial release of `kiwi-pack`: zero-unsafe Rust PE32+ executable compressor, section protector, and lossless static unpacker.
- Added pure-Rust LZ4-block compressor/decompressor, optional per-section LCG stream XOR masking (`--encrypt`), and BLAKE3 integrity verification.
- Added built-in x86_64 instruction encoder (`x64_asm`) generating an ~883-byte position-independent unpacker stub handling ASLR relocations, named and ordinal imports, W^X `VirtualProtect` transitions, and TLS callbacks.
- Added `pack`, `unpack`, `info`, `verify`, and standalone HTML layout report generation (`--report`).
