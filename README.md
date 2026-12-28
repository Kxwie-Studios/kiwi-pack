<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-pack logo" />
  <h1>kiwi-pack</h1>
  <p><strong>Transparent W^X PE32+ executable compressor, BCJ-filtered packer, and desktop workbench in pure Rust</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-pack?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-pack/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build-and-test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Zero-unsafe (<code>#![forbid(unsafe_code)]</code>) PE32+ binary packer and local desktop workbench. Compresses x86_64 Windows executables with an adaptive x86_64 BCJ (<code>E8</code>/<code>E9</code>) call/jump filter, LZ4-Fast or LZ4-HC, and optional stream XOR masking; emits a bounds-checked position-independent x86_64 stub in a strict W^X layout (<code>.kiwip0</code> / <code>.kiwip1</code> / <code>.kiwipd</code> / optional <code>.kiwipr</code>); preserves icons, manifests, overlays, and static TLS; and restores the exact original binary byte-for-byte via <code>kiwi-pack unpack</code> with BLAKE3 verification.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## Architecture

- **Local desktop workbench (`kiwi-pack` / `kiwi-pack ui`)**: Running `kiwi-pack` with no arguments opens a loopback (`127.0.0.1`) desktop app window guarded by `X-Kiwi-Pack-Token` CSRF headers, `X-Frame-Options: DENY`, strict CSP, and a loopback `Host` allowlist. Drop or load any PE32+ `.exe` to configure LZ4-HC/Fast, BCJ x64 filtering, stream XOR, resources, and overlays, inspect proportional SVG virtual address maps, compare before/after section tables and data directories, disassemble the generated `.kiwip1` x86_64 stub live, run round-trip BLAKE3 verification, and save packed/restored binaries or technical HTML reports.
- **Adaptive x86_64 BCJ (`E8`/`E9`) + LZ4-HC pipeline**: Converts relative 32-bit `CALL`/`JMP` displacements in executable sections to absolute offsets before LZ4-HC and only keeps the BCJ stream (`SEC_FLAG_BCJ`) when it beats plain LZ4. The position-independent stub reverses the filter in-place right after LZ4 decoding.
- **Strict W^X PE32+ layout**:
  - `.kiwip0` (`RW-`, zero bytes on disk): reserves the original PE's virtual address span so ASLR, `.pdata` exception unwinding, and internal RVAs remain intact after unpacking.
  - `.kiwip1` (`R-X`, non-writable): holds the `KIWIPK01` header, section descriptors, 4-API `KERNEL32.dll` import descriptors, outer `DIR_BASERELOC` entries (only when input supports ASLR), and the hand-encoded x86_64 unpacker stub.
  - `.kiwipd` (`RW-`, non-executable): holds stub IAT slots, optional bridged static TLS directory/template, compressed original PE headers, lossless gap/overlay patch metadata, and LZ4/BCJ/stored section blobs.
  - `.kiwipr` (`R--`, optional, enabled by default): relocated minimal Win32 resource section preserving `RT_ICON`, `RT_GROUP_ICON`, `RT_VERSION`, and `RT_MANIFEST`.
- **Runtime unpack sequence**: Computes runtime `ImageBase` via RIP-relative addressing, unmasks optional LCG stream XOR in `.kiwipd`, copies stored sections or decodes LZ4 + optional BCJ x64 into `.kiwip0`, applies `DIR_BASERELOC`, bridges the OS-allocated static TLS index into the unpacked `IMAGE_TLS_DIRECTORY64`, resolves `DIR_IMPORT` by name and ordinal, sets per-section W^X `VirtualProtect` (`R-X`, `R--`, `RW-`), invokes `DIR_TLS` callbacks, and tail-jumps to OEP.
- **End-to-end compatibility**: Packed binaries run natively on Windows x64 (including `catch_unwind` stack unwinding and multithreaded `thread_local!`), unpack at exact OEP under [kiwi-dump](https://github.com/Kxwie-Studios/kiwi-dump) `trace --mode oep`, and validate cleanly in [pe-lens](https://github.com/Kxwie-Studios/pe-lens).

## Usage

```bash
# Launch local desktop workbench
kiwi-pack
kiwi-pack ui app.exe

# Compress a Windows x64 PE32+ executable with LZ4-HC + x86_64 BCJ (default)
kiwi-pack pack app.exe --out app.packed.exe

# Compress + XOR stream mask + verify round-trip + technical HTML report
kiwi-pack pack app.exe --out app.packed.exe --level hc --encrypt --verify --report pack-report.html

# Compare original vs packed layout, entropy, directories, and pe-lens scores
kiwi-pack diff app.exe app.packed.exe

# Inspect KIWIPK01 header, flags, OEP, stub size, and compression ratio
kiwi-pack info app.packed.exe --json

# Verify BLAKE3 integrity without writing output
kiwi-pack verify app.packed.exe --json

# Lossless static unpack (restores exact original binary)
kiwi-pack unpack app.packed.exe --out app.restored.exe
```

## Build and test

Requires Rust stable (`1.80+`). The packer, static unpacker, diff, HTML report, and local workstation UI run on Windows, Linux, and macOS; live packed `.exe` execution tests run on Windows x64.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
