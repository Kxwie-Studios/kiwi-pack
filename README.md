<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-pack logo" />
  <h1>kiwi-pack</h1>
  <p><strong>Transparent W^X PE32+ EXE/DLL compressor, BCJ+Jcc packer, and desktop workbench in pure Rust</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-pack?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-pack/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build-and-test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Zero-unsafe (<code>#![forbid(unsafe_code)]</code>) PE32+ executable and DLL packer with a local desktop workbench. Compresses x86_64 Windows images with adaptive x86_64 BCJ (<code>E8</code>/<code>E9</code> + <code>0F 80..8F</code> near <code>Jcc</code>), LZ4-Fast or LZ4-HC, and optional SplitMix64-ARX or LCG stream masking; emits a bounds-checked 1,772-byte position-independent x86_64 stub with runtime FNV-1a64 integrity verification, atomic <code>DllMain</code> once-guarding, optional post-unpack <code>.kiwipd</code> scrubbing, and strict W^X layout (<code>.kiwip0</code> / <code>.kiwip1</code> / <code>.kiwipd</code> / optional <code>.kiwipr</code>); and restores the original binary bit-for-bit via <code>kiwi-pack unpack</code>.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-pack/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## Architecture

- **Local desktop workbench (`kiwi-pack` / `kiwi-pack ui`)**: Opens a loopback (`127.0.0.1`) desktop window guarded by `X-Kiwi-Pack-Token` CSRF headers, `X-Frame-Options: DENY`, strict CSP, and a loopback `Host` allowlist. Load any PE32+ `.exe` or `.dll` to configure LZ4-HC/Fast, BCJ+Jcc, SplitMix64-ARX/LCG cipher, runtime FNV-1a64 verification, `.kiwipd` scrubbing, resources, and overlays; inspect proportional SVG virtual address maps, section/directory diffs, and 4-preset benchmarks; disassemble the `.kiwip1` stub live; and export packed/restored images or HTML reports.
- **Adaptive x86_64 BCJ+Jcc + LZ4-HC**: Tests plain LZ4, `E8`/`E9` BCJ, and `E8`/`E9` + `0F 80..8F` near `Jcc rel32` BCJ per executable section and picks the smallest stream (`SEC_FLAG_BCJ` / `SEC_FLAG_BCJ_JCC`). Incompressible sections bypass LZ4 (`SEC_FLAG_STORED`).
- **PE32+ EXE and DLL support**: Packed DLLs (`FLAG_IS_DLL`) preserve `(hinstDLL, fdwReason, lpvReserved)` across stub execution and synchronize first-attach unpacking via an atomic `lock cmpxchg` guard in `.kiwipd`. Subsequent `DLL_THREAD_ATTACH` and `DLL_PROCESS_DETACH` calls jump straight to the original `DllMain`, zero-OEP DLLs return `TRUE`, and tampered or corrupt DLLs return `FALSE` from `DllMain` so `LoadLibraryA` fails cleanly without killing the host. Packed DLLs resolve exports dynamically via `LoadLibraryA` + `GetProcAddress`.
- **Runtime integrity and `.kiwipd` scrubbing**: Computes a 64-bit FNV-1a digest over all unpacked sections before relocations run and aborts on mismatch (`0xC0000022` on EXEs, `FALSE` on DLLs). Passing `--wipe-packed` zeroes each compressed blob in `.kiwipd` via `rep stosb` immediately after unpacking.
- **Strict W^X PE32+ layout**:
  - `.kiwip0` (`RW-`, 0 raw bytes): reserves the original virtual address span so ASLR, `.pdata` unwinding, exports, and internal RVAs stay aligned.
  - `.kiwip1` (`R-X`): holds the `KIWIPK01` header, section descriptors, 4-API `KERNEL32.dll` imports, outer `DIR_BASERELOC`, and the hand-encoded x86_64 unpacker stub.
  - `.kiwipd` (`RW-`): holds stub IAT slots, DLL once-guard flag, optional bridged static TLS directory/template, compressed original headers, lossless gap/overlay patches, and section blobs.
  - `.kiwipr` (`R--`, optional): relocated Win32 resource tree preserving `RT_ICON`, `RT_GROUP_ICON`, `RT_VERSION`, and `RT_MANIFEST`.

## Benchmark (`kiwi-pack.exe`, 1,423,872 B stripped release PE32+)

```text
Preset                 Packed   Ratio  Pack ms Verify ms    Ent.  pe-lens
fast                   742400   52.1%     39.4       4.2   7.165 57 packed-or-obfuscated
hc                     652800   45.8%     56.6       3.8   7.324 69 packed-or-obfuscated
hc+bcj                 633344   44.5%     97.3       4.7   7.317 69 packed-or-obfuscated
hc+bcj+arx+wipe        633344   44.5%     95.0       5.2   7.998 63 packed-or-obfuscated
```

## Usage

```bash
# Launch local desktop workbench
kiwi-pack
kiwi-pack ui sample.exe

# Compress a Windows x64 PE32+ EXE or DLL with LZ4-HC + adaptive BCJ+Jcc
kiwi-pack pack app.exe --out app.packed.exe
kiwi-pack pack plugin.dll --out plugin.packed.dll

# Pack with SplitMix64-ARX masking, .kiwipd scrubbing, round-trip verify, and HTML report
kiwi-pack pack app.exe --out app.packed.exe --cipher arx --wipe-packed --verify --report pack-report.html

# Run 4-preset size/speed/entropy benchmark matrix
kiwi-pack bench app.exe

# Compare original vs packed layout, entropy, directories, and pe-lens scores
kiwi-pack diff app.exe app.packed.exe

# Inspect KIWIPK01 metadata, runtime FNV-1a64 digest, and section flags
kiwi-pack info app.packed.exe --json

# Verify BLAKE3 + FNV-1a64 integrity or restore the exact original binary
kiwi-pack verify app.packed.exe --json
kiwi-pack unpack app.packed.exe --out app.restored.exe
```

## Build and test

Requires Rust stable (`1.80+`). The packer, static unpacker, diff, bench, HTML report, and local workbench UI run on Windows, Linux, and macOS; live packed `.exe` and `LoadLibraryA` `.dll` execution tests run on Windows x64.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
