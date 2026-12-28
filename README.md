<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-pack logo" />
  <h1>kiwi-pack</h1>
  <p><strong>Transparent W^X PE32+ executable compressor, section protector, and lossless static unpacker in pure Rust</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-pack?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-pack/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build--test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Zero-unsafe (<code>#![forbid(unsafe_code)]</code>) PE32+ binary packer that compresses x86_64 Windows executables with LZ4 blocks and optional stream XOR masking, emits a position-independent x86_64 unpacker stub with strict W^X section layout (<code>.kiwip0</code> / <code>.kiwip1</code> / <code>.kiwipd</code>), supports ASLR relocations, imports, and TLS callbacks, and restores the exact original binary byte-for-byte via <code>kiwi-pack unpack</code> with BLAKE3 integrity verification.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## Architecture

- **Strict W^X 3-Section PE32+ Layout**:
  - `.kiwip0` (`RW-`, zero bytes on disk): reserves the original PE's exact virtual address span so ASLR, `.pdata` exception unwinding, and internal RVAs remain identical after unpacking.
  - `.kiwip1` (`R-X`, non-writable): holds the identifiable `KIWIPK01` metadata header, section descriptor table, minimal 4-API `KERNEL32.dll` import descriptors, dummy `DIR_BASERELOC` entry for ASLR, and the hand-encoded position-independent x86_64 unpacker stub (~883 bytes).
  - `.kiwipd` (`RW-`, non-executable): holds the stub IAT slots, compressed original PE headers, and LZ4-compressed (optionally stream-masked) section streams.
- **Runtime Unpack Sequence**: Computes runtime `ImageBase` via RIP-relative addressing, optionally unmasks compressed blobs in `.kiwipd`, decompresses every original section into `.kiwip0`, applies `DIR_BASERELOC` (`DIR64` / `HIGHLOW`), resolves `DIR_IMPORT` by name and ordinal (`LoadLibraryA` / `GetProcAddress`), applies per-section W^X `VirtualProtect` (`R-X`, `R--`, `RW-`), invokes `DIR_TLS` callbacks, and tail-jumps to the original EntryPoint.
- **Lossless Static Unpack & Integrity Check**: Stores compressed original PE headers and the original file's BLAKE3-256 digest inside `KIWIPK01`. `kiwi-pack unpack` restores the exact original `.exe` bit-for-bit and fails closed on any tampered byte.
- **End-to-End Compatibility**: Designed as the transparent counterpart to [kiwi-dump](https://github.com/Kxwie-Studios/kiwi-dump) and [pe-lens](https://github.com/Kxwie-Studios/pe-lens): binaries packed with `kiwi-pack` run natively on Windows x64, unpack dynamically at exact OEP under `kiwi-dump trace --mode oep`, and validate cleanly in `pe-lens`.

## Usage

```bash
# Compress a Windows x64 PE32+ executable
kiwi-pack pack app.exe --out app.packed.exe

# Compress + XOR stream mask + generate standalone HTML layout report
kiwi-pack pack app.exe --out app.packed.exe --encrypt --report pack-report.html

# Inspect KIWIPK01 header, OEP, stub size, and compression ratio
kiwi-pack info app.packed.exe

# Verify BLAKE3 integrity without writing output
kiwi-pack verify app.packed.exe

# Lossless static unpack (restores exact original binary)
kiwi-pack unpack app.packed.exe --out app.restored.exe
```

## Build & Test

Requires Rust stable (`1.80+`). The packer and static unpacker run on Windows, Linux, and macOS; live packed `.exe` execution tests run on Windows x64.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
