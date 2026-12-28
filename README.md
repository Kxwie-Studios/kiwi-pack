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
    Zero-unsafe (<code>#![forbid(unsafe_code)]</code>) PE32+ binary packer that compresses x86_64 Windows executables with LZ4-Fast or LZ4-HC and optional stream XOR masking, emits a bounds-checked position-independent x86_64 unpacker stub with strict W^X layout (<code>.kiwip0</code> / <code>.kiwip1</code> / <code>.kiwipd</code> / optional <code>.kiwipr</code>), preserves icons/manifests/overlays and static TLS, and restores the exact original binary byte-for-byte via <code>kiwi-pack unpack</code> with BLAKE3 verification.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## Architecture

- **Strict W^X PE32+ Layout**:
  - `.kiwip0` (`RW-`, zero bytes on disk): reserves the original PE's exact virtual address span so ASLR, `.pdata` exception unwinding, and internal RVAs remain identical after unpacking.
  - `.kiwip1` (`R-X`, non-writable): holds the `KIWIPK01` metadata header, section descriptor table, minimal 4-API `KERNEL32.dll` import descriptors, outer `DIR_BASERELOC` entries (only when input supports ASLR), and the hand-encoded position-independent x86_64 unpacker stub.
  - `.kiwipd` (`RW-`, non-executable): holds stub IAT slots, optional bridged static TLS directory/template, compressed original PE headers, lossless gap/overlay patch metadata, and LZ4/stored section blobs (with per-section raw bypass when compression does not shrink).
  - `.kiwipr` (`R--`, optional, enabled by default): relocated minimal Win32 resource section preserving `RT_ICON`, `RT_GROUP_ICON`, `RT_VERSION`, and `RT_MANIFEST` so Explorer icons, version info, and DPI/UAC manifests survive packing.
- **Runtime Unpack Sequence**: Computes runtime `ImageBase` via RIP-relative addressing, unmasks optional LCG stream XOR in `.kiwipd`, copies stored sections or decodes LZ4 with explicit input/output bounds checks into `.kiwip0`, applies `DIR_BASERELOC` (`DIR64`/`HIGHLOW`), bridges the OS-allocated static TLS index into the unpacked `IMAGE_TLS_DIRECTORY64`, resolves `DIR_IMPORT` by name and ordinal (`LoadLibraryA`/`GetProcAddress`), applies per-section W^X `VirtualProtect` (`R-X`, `R--`, `RW-`) with failure checks, invokes `DIR_TLS` callbacks, and tail-jumps to OEP.
- **Lossless Static Unpack & Overlay Support**: Stores compressed original PE headers, section streams, and gap/overlay restoration patches alongside the original file's BLAKE3-256 digest. `kiwi-pack unpack` restores the exact original `.exe` bit-for-bit even for Authenticode-signed or overlay-bearing binaries, while `--keep-overlay` (default on) appends non-signature overlays for live runtime reads.
- **End-to-End Compatibility**: Designed as the transparent counterpart to [kiwi-dump](https://github.com/Kxwie-Studios/kiwi-dump) and [pe-lens](https://github.com/Kxwie-Studios/pe-lens): packed binaries run natively on Windows x64 (including `catch_unwind` stack unwinding and multithreaded TLS), unpack at exact OEP under `kiwi-dump trace --mode oep`, and validate cleanly in `pe-lens`.

## Usage

```bash
# Compress a Windows x64 PE32+ executable with LZ4-HC (default)
kiwi-pack pack app.exe --out app.packed.exe

# Compress + XOR stream mask + verify round-trip + standalone HTML layout report
kiwi-pack pack app.exe --out app.packed.exe --level hc --encrypt --verify --report pack-report.html

# Compare original vs packed layout, entropy, directories, and pe-lens scores
kiwi-pack diff app.exe app.packed.exe

# Inspect KIWIPK01 header, OEP, stub size, and compression ratio
kiwi-pack info app.packed.exe --json

# Verify BLAKE3 integrity without writing output
kiwi-pack verify app.packed.exe --json

# Lossless static unpack (restores exact original binary)
kiwi-pack unpack app.packed.exe --out app.restored.exe
```

## Build & Test

Requires Rust stable (`1.80+`). The packer, static unpacker, diff, and HTML report run on Windows, Linux, and macOS; live packed `.exe` execution tests run on Windows x64.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
