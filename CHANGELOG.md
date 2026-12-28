# Changelog

## v1.0.0

- Initial release of `kiwi-pack`: zero-unsafe Rust PE32+ executable compressor, section protector, and lossless static unpacker.
- Added pure-Rust LZ4-block compressor/decompressor, optional per-section LCG stream XOR masking (`--encrypt`), and BLAKE3 integrity verification.
- Added built-in x86_64 instruction encoder (`x64_asm`) generating an ~883-byte position-independent unpacker stub handling ASLR relocations, named and ordinal imports, W^X `VirtualProtect` transitions, and TLS callbacks.
- Added `pack`, `unpack`, `info`, `verify`, and standalone HTML layout report generation (`--report`).
