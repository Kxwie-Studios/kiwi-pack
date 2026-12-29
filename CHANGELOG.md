# Changelog

## v1.3.0

- Added PE32+ DLL packing (`IMAGE_FILE_DLL` / `FLAG_IS_DLL`): preserves `(hinstDLL, fdwReason, lpvReserved)` across stub execution, guards unpacking with an atomic `lock cmpxchg` once-flag in `.kiwipd` so `DLL_THREAD_ATTACH` and `DLL_PROCESS_DETACH` forward straight to `DllMain`, supports zero-OEP export DLLs, and returns `FALSE` cleanly from `DllMain` on tamper or unpack failure instead of terminating the host process.
- Expanded adaptive x86_64 BCJ filtering (`SEC_FLAG_BCJ_JCC` / `FLAG_BCJ_JCC`) to handle both `E8`/`E9` call/jump and `0F 80..8F` near conditional `Jcc rel32` displacements, automatically choosing whichever of `BCJ+Jcc`, `BCJ`, or plain LZ4 produces the smallest compressed section.
- Added a 64-bit SplitMix64-ARX nonlinear stream cipher (`--cipher arx|lcg`, defaulting to `arx` with `--encrypt` while remaining backward-compatible with legacy LCG-masked v1.0-v1.2 binaries on `unpack`/`verify`).
- Added runtime 64-bit FNV-1a payload integrity verification (`FLAG_RUNTIME_HASH`, enabled by default with `--no-runtime-hash` override) inside the `.kiwip1` stub before relocations and OEP transfer (`ExitProcess(0xC0000022)` on EXEs, `FALSE` on DLLs), plus optional post-unpack `.kiwipd` compressed-blob scrubbing (`--wipe-packed` / `rep stosb`).
- Added `kiwi-pack bench <sample.exe|dll> [--json]` and a matching Benchmarks tab (`POST /api/bench`), cipher/integrity/wipe controls, `.dll` upload/download handling, and dynamic `CARGO_PKG_VERSION` labels in the desktop workbench UI and HTML report.

## v1.2.0

- Added reversible x86_64 BCJ (`E8`/`E9` relative-to-absolute branch) pre-compression filter (`SEC_FLAG_BCJ` / `FLAG_BCJ_X64`, enabled by default with `--no-bcj` override) plus an in-place x64 BCJ decoder inside the `.kiwip1` unpacker stub, selecting BCJ per executable section only when it strictly improves compressed size.
- Added a zero-unsafe local desktop workbench UI (`kiwi-pack` with no arguments or `kiwi-pack ui [sample.exe]`) hardened with loopback `Host` allowlisting, `X-Kiwi-Pack-Token` CSRF protection, `X-Frame-Options: DENY`, and CSP. Includes drag-and-drop/path loading, live pack/verify/unpack controls, proportional SVG virtual address layout maps, section and data-directory diff tables, and live `.kiwip1` x86_64 stub disassembly.
- Redesigned the standalone HTML report (`--report`) into a dense technical spec sheet with an inline SVG virtual address ruler and method breakdown (`LZ4-HC+BCJ`, `LZ4-HC`, `STORED`).

## v1.1.0

- Added pure-Rust LZ4-HC compressor (`--level fast|hc`, defaulting to `hc`), faster incompressible step acceleration in LZ4-Fast, per-section raw bypass (`SEC_FLAG_STORED`) to prevent high-entropy section expansion, and strict OOM/bounds hardening in both Rust and x64 stub decoders.
- Added lossless overlay and inter-section gap preservation (`ext_meta` patches) so `unpack` and `verify` stay bit-for-bit exact on signed or overlay-bearing binaries, plus runtime overlay forwarding (`--keep-overlay` / `--no-overlay`).
- Added selective Win32 resource preservation (`.kiwipr` `R--` section retaining `RT_ICON`, `RT_GROUP_ICON`, `RT_VERSION`, and `RT_MANIFEST`) and outer static TLS bridging (`IMAGE_TLS_DIRECTORY64` template + runtime TLS index copy).
- Fixed `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` stripping, non-ASLR binary handling (no forced `DYNAMIC_BASE` when relocations are stripped), `RawSize > VirtualSize` section clamping, `NumberOfRvaAndSizes < 16` bounds, odd `e_lfanew` PE checksum, COFF symbol pointer cleanup, `VirtualProtect` failure check, and null import descriptor checks in the stub.
- Added `kiwi-pack diff <orig.exe> <packed.exe> [--json]`, strict CLI validation (`--no-expand`, `--force`, `--verify`, `verify --json`), and an upgraded HTML report with a virtual address layout map and `pe-lens` triage summary.

## v1.0.0

- Initial release of `kiwi-pack`: zero-unsafe Rust PE32+ executable compressor, section protector, and lossless static unpacker.
- Added pure-Rust LZ4-block compressor/decompressor, optional per-section LCG stream XOR masking (`--encrypt`), and BLAKE3 integrity verification.
- Added built-in x86_64 instruction encoder (`x64_asm`) generating a position-independent unpacker stub handling ASLR relocations, named and ordinal imports, W^X `VirtualProtect` transitions, and TLS callbacks.
- Added `pack`, `unpack`, `info`, `verify`, and standalone HTML layout report generation (`--report`).
