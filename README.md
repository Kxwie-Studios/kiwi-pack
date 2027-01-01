<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-pack logo" />
  <h1>kiwi-pack</h1>
  <p><strong>Transparent W^X PE32+ EXE/DLL compressor, educational reverse-engineering packer, and desktop workbench in pure Rust</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-pack?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-pack/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build-and-test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Zero-unsafe (<code>#![forbid(unsafe_code)]</code>) PE32+ executable and DLL packer with a local desktop workbench. Compresses x86_64 Windows images using optimal-parse LZ4-Max, LZ4-HC, or LZ4-Fast with adaptive x86_64 BCJ+RIP/Jcc and stride-4/8 Delta pre-filters; supports parameterized per-build ARX-CBC, SplitMix64-ARX, or LCG masking with section-chained FNV-1a64 keying; emits a bounds-checked position-independent x86_64 stub with strict W^X layout (<code>.kiwip0</code> / <code>.kiwip1</code> / <code>.kiwipd</code> / optional <code>.kiwipr</code>) and explicit <code>KERNEL32.dll</code> imports; restores standard builds bit-for-bit via <code>kiwi-pack unpack</code>; and includes an optional <code>--challenge</code> mode for educational unpacking practice.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## Architecture

- **Compression and pre-filters**: Three wire-compatible LZ4 block encoders (`--level fast|hc|max`), where `max` runs dynamic-programming optimal match selection over a 16-bit hash chain. Executable sections test plain LZ4, `E8`/`E9` BCJ, `E8`/`E9` + `0F 80..8F` near `Jcc` BCJ, and full RIP-relative `BCJ+RIP` (`E8`/`E9`, `0F 80..8F`, `FF 15`/`FF 25` IAT calls/jumps, and `48/4C 8B/8D [rip+disp32]` loads). Non-executable sections test plain LZ4, 32-bit word Delta4, and 64-bit word Delta8 (`SEC_FLAG_DELTA4` / `SEC_FLAG_DELTA8`) to compress `.pdata` and pointer tables. Incompressible sections store raw bytes (`SEC_FLAG_STORED`).
- **Ciphers and integrity**: Supports `arx-cbc` (seed-derived odd multipliers, Weyl step, `ror` shifts, and ciphertext feedback), `arx` (SplitMix64), and legacy `lcg` stream masking. Adding `--chain-keys` mixes the running unpacked FNV-1a64 digest into each subsequent section's decrypt key, and `--verify-sections` checks individual per-section FNV-1a64 digests plus a contiguous FNV-1a64 digest over the `KIWIPK02` header and section table before unpacking (`0xC0000022` on EXEs, `FALSE` on DLLs). Passing `--wipe-packed` zeros compressed blobs in `.kiwipd` via `rep stosb` right after unpacking.
- **Educational challenge mode (`--challenge`)**: Keeps transparent `KIWIPK02` headers, `.kiwip*` sections, and standard `KERNEL32.dll` imports (`LoadLibraryA`, `GetProcAddress`, `VirtualProtect`, `ExitProcess`) while enabling `--strip-meta` (omits static round-trip blobs so `unpack` refuses static recovery), `--stolen-oep` (relocates up to 8 OEP prologue instructions / 48 bytes into `.kiwip1`'s stub tail, rebasing RIP-relative `call rel32`, `call [rip+disp32]`, and `lea`/`mov` `[rip+disp32]` displacements, filling the original prologue with `0xCC`, and jumping back cleanly), `--seed` register/stack/phase permutation (`StubRegAlloc`), `--chain-keys`, `--verify-sections`, `--wipe-packed`, and `--cipher arx-cbc`.
- **PE32+ EXE and DLL support**: Packed DLLs (`FLAG_IS_DLL`) preserve `(hinstDLL, fdwReason, lpvReserved)` and synchronize first-attach unpacking via an atomic `lock cmpxchg` guard in `.kiwipd`. Handles ASLR relocations, named and ordinal imports, delay-imports, cleared bound-imports, static TLS templates and callback-only TLS directories (`AddressOfCallBacks`), runtime overlays, and preserved Win32 resources (`.kiwipr`).
- **Local desktop workbench (`kiwi-pack` / `kiwi-pack ui`)**: Runs on `127.0.0.1` with `X-Kiwi-Pack-Token` CSRF checks, `X-Frame-Options: DENY`, strict CSP, and a loopback `Host` allowlist. Exposes all v2.0 packing options, a Challenge Mode quick preset, per-section filter badges, stolen-OEP disassembly previews, proportional SVG VA maps, 6-preset benchmarks, live `.kiwip1` stub disassembly, and standalone HTML reports.

## Benchmark (`kiwi-pack.exe`, 1,574,400 B stripped release PE32+)

```text
Preset                     Packed   Ratio  Pack ms Verify ms    Ent.  pe-lens
fast                       821760   52.2%     56.9       4.9   7.162 57 packed-or-obfuscated
hc                         721408   45.8%     86.2       4.8   7.319 69 packed-or-obfuscated
max                        708096   45.0%    328.8       4.7   7.353 69 packed-or-obfuscated
hc+bcj+delta               692224   44.0%    142.1       5.3   7.344 69 packed-or-obfuscated
max+bcj+delta+arx-cbc      680960   43.3%    889.9       8.0   7.998 63 packed-or-obfuscated
challenge                  679936   43.2%    871.7       6.9   7.999 63 packed-or-obfuscated
```

## Usage

```bash
# Launch local desktop workbench
kiwi-pack
kiwi-pack ui sample.exe

# Lossless pack with LZ4-Max, BCJ+Jcc, Delta4/8, ARX-CBC, chained keys, and HTML report
kiwi-pack pack app.exe --out app.packed.exe --level max --cipher arx-cbc --chain-keys --verify-sections --wipe-packed --verify --report pack-report.html

# Build an educational crackme target (stripped static metadata + stolen OEP + permuted stub)
kiwi-pack pack crackme.exe --out crackme.challenge.exe --challenge --seed 2026 --verify

# Batch pack and verify a directory of PE32+ EXEs and DLLs
kiwi-pack batch .\bin --out-dir .\packed --preset max+bcj+delta+arx-cbc

# Run 6-preset benchmark matrix
kiwi-pack bench app.exe

# Diff, inspect, verify, or restore a lossless packed image
kiwi-pack diff app.exe app.packed.exe
kiwi-pack info app.packed.exe --json
kiwi-pack verify app.packed.exe --json
kiwi-pack unpack app.packed.exe --out app.restored.exe
```

## Build and test

Requires Rust stable (`1.80+`). The packer, static unpacker, batch runner, diff, bench, HTML report, and workbench UI run on Windows, Linux, and macOS; live packed `.exe` and `LoadLibraryA` `.dll` execution tests run on Windows x64.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
