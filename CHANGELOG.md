# Changelog

## v2.1.0

- Added adaptive x86_64 RIP-relative BCJ pre-filter (`SEC_FLAG_BCJ_RIP` / `FLAG_BCJ_RIP`, `bcj_x64_rip_encode` / `bcj_x64_rip_decode`) transforming `E8`/`E9` branches, `0F 80..8F` near Jcc, `FF 15`/`FF 25` IAT calls/jumps, and `48/4C 8B/8D [rip+disp32]` data loads into section-absolute offsets, with a matching in-place x86_64 decoder in `.kiwip1`.
- Upgraded `--stolen-oep` prologue relocation to handle up to 8 instructions (48 bytes) including RIP-relative `call rel32` (`E8`) and RIP-relative ModRM instructions (`lea`, `mov`, `movzx`/`movsx`, `cmp`, `test`, `add`/`sub`/`xor`, `call [rip+disp32]`), rebasing every `disp32` to the stub tail VA (`stolen_oep_relocated_fixups`) and automatically selecting register-free `jmp rel32` tail resumption when stolen code contains a `call`.
- Updated `pe-lens` dependency to `v2.6.0` (`iced-x86` disassembly engine).

## v2.0.0

- Added dynamic-programming optimal-parse LZ4 (`--level max` / `CompressionLevel::Max`) with a 16-bit hash chain, staying wire-compatible with the existing x86_64 stub decoder while trimming an extra 13 KB off `kiwi-pack.exe` compared to LZ4-HC.
- Added adaptive stride-4 and stride-8 word-delta pre-filters (`src/bcj.rs`, `SEC_FLAG_DELTA4` / `SEC_FLAG_DELTA8`, enabled by default with `--no-delta`) for non-executable sections like `.pdata` and `.rdata`, with matching 32-bit and 64-bit accumulator unfilter loops in the `.kiwip1` stub.
- Added a parameterized per-build ARX-CBC stream cipher (`--cipher arx-cbc` / `StreamCipher::ArxCbc`) using seed-derived odd multipliers, Weyl step, bit rotations (`ror`), and ciphertext feedback, plus section-chained FNV-1a64 keying (`--chain-keys`) so any 1-byte tamper avalanches across all subsequent sections.
- Added `KIWIPK02` format support and educational reverse-engineering challenge mode (`--challenge` / `PackOptions::challenge_mode`):
  - `--strip-meta` drops lossless static recovery blobs (`orig_hdr_comp`, `ext_meta`, original raw offsets/sizes) and clears `FLAG_STATIC_META`, causing `kiwi-pack unpack` to refuse static recovery.
  - `--stolen-oep` uses `pe-lens`'s x86_64 decoder (plus base-relocation range checks) to relocate up to 8 position-independent, non-branch OEP prologue instructions (up to 32 bytes) into the `.kiwip1` stub tail, fills the original OEP bytes with `0xCC`, and resumes via a live hash-derived `jmp r11` under `FLAG_HASH_OEP` (falling back to ASLR-invariant `jmp rel32` when `r11` is referenced or hash-OEP is disabled).
  - `--seed <u64>` drives `StubRegAlloc` to permute the stub's callee-saved register roles, scratch registers, prologue/epilogue save order, stack slot offsets, and post-unpack phase ordering across builds, while synthesizing `arx-cbc` parameters (`weyl`, `mul1`, `mul2`, `fb_mul`) at runtime from `HDR_STUB_SEED` rather than emitting raw 64-bit immediates.
  - `--verify-sections` hashes each unpacked section individually and checks a contiguous FNV-1a64 digest over the `KIWIPK02` header and section table before unpacking (`0xC0000022` on EXEs, `FALSE` on DLLs).
  - Under `--challenge`, enabled hash-derived OEP masking (`FLAG_HASH_OEP`, decoding `orig_oep_rva` from live cumulative FNV-1a64), a 2 KiB post-unpack OEP window ARX-CBC transform (`FLAG_POST_XFORM`) keyed by non-OEP section hashes right before relocations/`VirtualProtect`, and a seed-shuffled rolled-state control-flow flattening dispatcher (`cff_dispatch`) with decoy tamper states for post-unpack stub phases.
- Hardened PE32+ compatibility for delay-imports, bound-imports, and static TLS callbacks (including callback-only TLS directories with no raw template range and writable delay-IAT fallback when stripping `GUARD_CF`).
- Added `kiwi-pack batch <dir> --out-dir <dir> [--preset ...] [--recursive] [--json]` for directory-scale packing and verification, and expanded `kiwi-pack bench` to a 6-preset matrix (`fast`, `hc`, `max`, `hc+bcj+delta`, `max+bcj+delta+arx-cbc`, `challenge`).
- Updated the local desktop workbench UI and standalone HTML report with v2.0 options, a Challenge Mode quick preset, per-section filter badges (`BCJ+Jcc`, `Delta4`, `Delta8`, `Stored`), stolen-OEP byte/disassembly previews, and 6-preset benchmarks.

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
