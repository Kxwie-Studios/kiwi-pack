#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use kiwi_pack::batch::batch_pack_dir;
use kiwi_pack::bench::bench_pe;
use kiwi_pack::diff::diff_pe_bytes;
use kiwi_pack::html_report::render_pack_report_html;
use kiwi_pack::packer::{
    inspect_packed, pack_pe, unpack_pe, verify_packed, verify_payload_integrity,
};
use kiwi_pack::server::run_ui_server;
use kiwi_pack::{CompressionLevel, PackOptions, StreamCipher};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        cmd_ui(&[]);
        return;
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => print_help(),
        "-V" | "--version" | "version" => println!("kiwi-pack {}", env!("CARGO_PKG_VERSION")),
        "ui" => cmd_ui(&args[1..]),
        "pack" => cmd_pack(&args[1..]),
        "unpack" => cmd_unpack(&args[1..]),
        "info" => cmd_info(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        "batch" => cmd_batch(&args[1..]),
        other => {
            eprintln!("unknown subcommand: {other}");
            print_help();
            process::exit(2);
        }
    }
}

fn print_help() {
    println!(
        "kiwi-pack {} - Transparent W^X PE32+ compressor, reverse-engineering packer, and workbench

USAGE:
  kiwi-pack                                  Launch local desktop workbench UI
  kiwi-pack ui [sample.exe|dll] [--port N] [--browser] [--no-open]
  kiwi-pack pack <in.exe|dll> --out <packed.exe|dll> [--level fast|hc|max]
                 [--no-bcj] [--no-delta] [--encrypt] [--cipher arx-cbc|arx|lcg|none]
                 [--seed N] [--chain-keys] [--verify-sections] [--stolen-oep]
                 [--strip-meta] [--challenge] [--no-runtime-hash] [--wipe-packed]
                 [--no-resources] [--no-overlay] [--no-expand] [--force]
                 [--verify] [--report report.html] [--json]
  kiwi-pack unpack <packed.exe|dll> --out <restored.exe|dll> [--json]
  kiwi-pack info <packed.exe|dll> [--json]
  kiwi-pack verify <packed.exe|dll> [--json]
  kiwi-pack diff <orig.exe|dll> <packed.exe|dll> [--json]
  kiwi-pack bench <sample.exe|dll> [--json]
  kiwi-pack batch <dir> --out-dir <dir> [--preset <name>] [--seed N] [--recursive] [--json]",
        env!("CARGO_PKG_VERSION")
    );
}

fn default_pe_ext(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("dll") => "dll",
        _ => "exe",
    }
}

fn cmd_ui(args: &[String]) {
    let mut file: Option<PathBuf> = None;
    let mut port: u16 = 0;
    let mut open = true;
    let mut app_window = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                let raw = require_arg(args, &mut i, "--port");
                port = raw.parse::<u16>().unwrap_or_else(|_| {
                    eprintln!("error: invalid --port '{raw}'");
                    process::exit(2);
                });
            }
            "--browser" => app_window = false,
            "--no-open" => open = false,
            other if !other.starts_with('-') && file.is_none() => {
                file = Some(PathBuf::from(other));
            }
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
        i += 1;
    }
    if let Err(err) = run_ui_server(port, file.as_deref(), open, app_window) {
        eprintln!("error starting kiwi-pack UI server: {err}");
        process::exit(1);
    }
}

fn require_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> &'a str {
    *i += 1;
    match args.get(*i) {
        Some(v) => v.as_str(),
        None => {
            eprintln!("error: missing value for {flag}");
            process::exit(2);
        }
    }
}

fn cmd_pack(args: &[String]) {
    let Some(input) = args.first().map(PathBuf::from) else {
        eprintln!("usage: kiwi-pack pack <in.exe|dll> --out <packed.exe|dll> [options]");
        process::exit(2);
    };

    let mut out_path: Option<PathBuf> = None;
    let mut report_html: Option<PathBuf> = None;
    let mut opts = PackOptions::default();
    let mut verify_after = false;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                out_path = Some(PathBuf::from(require_arg(args, &mut i, "--out")));
            }
            "--report" => {
                report_html = Some(PathBuf::from(require_arg(args, &mut i, "--report")));
            }
            "--level" => {
                let raw = require_arg(args, &mut i, "--level");
                opts.level = match raw {
                    "fast" => CompressionLevel::Fast,
                    "hc" => CompressionLevel::Hc,
                    "max" => CompressionLevel::Max,
                    other => {
                        eprintln!(
                            "error: invalid --level '{other}' (expected 'fast', 'hc', or 'max')"
                        );
                        process::exit(2);
                    }
                };
            }
            "--cipher" => {
                let raw = require_arg(args, &mut i, "--cipher");
                match raw {
                    "arx-cbc" => {
                        opts.encrypt = true;
                        opts.cipher = StreamCipher::ArxCbc;
                    }
                    "arx" => {
                        opts.encrypt = true;
                        opts.cipher = StreamCipher::Arx;
                    }
                    "lcg" => {
                        opts.encrypt = true;
                        opts.cipher = StreamCipher::Lcg;
                    }
                    "none" => {
                        opts.encrypt = false;
                    }
                    other => {
                        eprintln!(
                            "error: invalid --cipher '{other}' (expected 'arx-cbc', 'arx', 'lcg', or 'none')"
                        );
                        process::exit(2);
                    }
                }
            }
            "--challenge" => {
                let prev_seed = opts.seed;
                let prev_allow = opts.allow_expansion;
                opts = PackOptions::challenge_mode(prev_seed);
                opts.allow_expansion = prev_allow;
            }
            "--bcj" => opts.bcj = true,
            "--no-bcj" => opts.bcj = false,
            "--delta" => opts.delta = true,
            "--no-delta" => opts.delta = false,
            "--encrypt" => opts.encrypt = true,
            "--chain-keys" => {
                opts.chain_keys = true;
                opts.encrypt = true;
            }
            "--strip-meta" => opts.strip_meta = true,
            "--stolen-oep" => opts.stolen_oep = true,
            "--verify-sections" => opts.verify_sections = true,
            "--seed" => {
                let raw = require_arg(args, &mut i, "--seed");
                match parse_u64(raw) {
                    Some(v) => opts.seed = Some(v),
                    None => {
                        eprintln!("error: invalid --seed value '{raw}'");
                        process::exit(2);
                    }
                }
            }
            "--runtime-hash" => opts.runtime_integrity = true,
            "--no-runtime-hash" => opts.runtime_integrity = false,
            "--wipe-packed" => opts.wipe_packed = true,
            "--keep-resources" => opts.keep_resources = true,
            "--no-resources" => opts.keep_resources = false,
            "--keep-overlay" => opts.preserve_overlay = true,
            "--no-overlay" => opts.preserve_overlay = false,
            "--no-expand" => opts.allow_expansion = false,
            "--force" => opts.allow_expansion = true,
            "--verify" => verify_after = true,
            "--json" => as_json = true,
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
        i += 1;
    }

    let out_path = out_path.unwrap_or_else(|| {
        let stem = input
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "out".to_string());
        let ext = default_pe_ext(&input);
        input.with_file_name(format!("{stem}.packed.{ext}"))
    });

    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", input.display());
            process::exit(1);
        }
    };

    match pack_pe(&bytes, &opts) {
        Ok((packed, report)) => {
            if verify_after {
                let check = if opts.strip_meta {
                    verify_payload_integrity(&packed).map(|_| ())
                } else {
                    verify_packed(&packed).map(|_| ())
                };
                if let Err(err) = check {
                    eprintln!("error: post-pack verification failed: {err}");
                    process::exit(1);
                }
            }
            if let Err(err) = fs::write(&out_path, &packed) {
                eprintln!("failed writing {}: {err}", out_path.display());
                process::exit(1);
            }
            if let Some(html_path) = report_html {
                let name = input
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| input.display().to_string());
                if let Err(err) = fs::write(&html_path, render_pack_report_html(&name, &report)) {
                    eprintln!("failed writing HTML report: {err}");
                    process::exit(1);
                }
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                let sec_names = report
                    .output_sections
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join("/");
                let kind = if report.is_dll {
                    "PE32+ DLL"
                } else {
                    "PE32+ EXE"
                };
                let cipher_str = match report.cipher {
                    Some(StreamCipher::ArxCbc) => "arx-cbc",
                    Some(StreamCipher::Arx) => "arx",
                    Some(StreamCipher::Lcg) => "lcg",
                    None => "off",
                };
                println!(
                    "Packed ({kind}, {}) {} -> {}",
                    report.magic,
                    input.display(),
                    out_path.display()
                );
                println!(
                    "Size    : {} -> {} bytes ({:.1}%, level={:?}, bcj={}, jcc={}, delta4={}, delta8={}, cipher={}, chain={}, wipe={})",
                    report.original_size,
                    report.packed_size,
                    report.ratio_pct,
                    report.compression_level,
                    report.bcj_enabled,
                    report.bcj_jcc_enabled,
                    report.delta4_enabled,
                    report.delta8_enabled,
                    cipher_str,
                    report.chain_keys,
                    report.wipe_packed
                );
                println!(
                    "Stub    : OEP 0x{:08x} -> Stub 0x{:08x} ({} B, W^X {sec_names}, fnv64=0x{:016x}, seed=0x{:x}, stolen={}B, stripped={})",
                    report.original_oep_rva,
                    report.stub_entry_rva,
                    report.stub_code_size,
                    report.runtime_fnv64,
                    report.stub_seed,
                    report.stolen_oep_len,
                    report.strip_meta
                );
                if let (Some(score), Some(verdict)) =
                    (&report.pe_lens_score, &report.pe_lens_verdict)
                {
                    println!(
                        "Checks  : pe-lens={score}/100 ({verdict}) checksum={} rsrc={} tls={} tls_cb={} delay={} overlay={}B",
                        report.checksum_valid,
                        report.resources_preserved,
                        report.static_tls_bridged,
                        report.tls_callbacks_count,
                        report.delay_imports_count,
                        report.overlay_bytes
                    );
                }
                println!(
                    "BLAKE3  : orig={} packed={}",
                    if report.strip_meta {
                        "(stripped)"
                    } else {
                        report.original_blake3.as_str()
                    },
                    report.packed_blake3
                );
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn cmd_unpack(args: &[String]) {
    let Some(input) = args.first().map(PathBuf::from) else {
        eprintln!("usage: kiwi-pack unpack <packed.exe|dll> --out <restored.exe|dll> [--json]");
        process::exit(2);
    };
    let mut out_path: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                out_path = Some(PathBuf::from(require_arg(args, &mut i, "--out")));
            }
            "--json" => as_json = true,
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
        i += 1;
    }
    let out_path =
        out_path.unwrap_or_else(|| PathBuf::from(format!("restored.{}", default_pe_ext(&input))));
    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", input.display());
            process::exit(1);
        }
    };
    match unpack_pe(&bytes) {
        Ok((restored, report)) => {
            if let Err(err) = fs::write(&out_path, &restored) {
                eprintln!("failed writing {}: {err}", out_path.display());
                process::exit(1);
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("Restored {} -> {}", input.display(), out_path.display());
                println!(
                    "Size    : {} -> {} bytes (BLAKE3 verified: {})",
                    report.packed_size, report.restored_size, report.blake3
                );
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn cmd_info(args: &[String]) {
    let Some(input) = args.first().map(PathBuf::from) else {
        eprintln!("usage: kiwi-pack info <packed.exe|dll> [--json]");
        process::exit(2);
    };
    let mut as_json = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "--json" => as_json = true,
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
    }
    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", input.display());
            process::exit(1);
        }
    };
    match inspect_packed(&bytes) {
        Ok(info) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                let cipher_str = match info.cipher {
                    Some(StreamCipher::ArxCbc) => "arx-cbc",
                    Some(StreamCipher::Arx) => "arx",
                    Some(StreamCipher::Lcg) => "lcg",
                    None => "off",
                };
                println!(
                    "Magic={} Type={} Cipher={} Chain={} LZ4Max={} LZ4HC={} BCJ={} Jcc={} Delta={} SecFNV={} FNV64={} Wipe={} StaticMeta={} Sections={} Stub={}B",
                    info.magic,
                    if info.is_dll { "DLL" } else { "EXE" },
                    cipher_str,
                    info.chain_keys,
                    info.lz4_max,
                    info.lz4_hc,
                    info.bcj_enabled,
                    info.bcj_jcc_enabled,
                    info.delta_enabled,
                    info.verify_sections,
                    info.runtime_integrity,
                    info.wipe_packed,
                    info.static_meta_present,
                    info.section_count,
                    info.stub_code_size
                );
                println!(
                    "OEP=0x{:08x} StubEP=0x{:08x} OrigBase=0x{:016x} RuntimeFNV64=0x{:016x} HeaderFNV64=0x{:016x} Seed=0x{:x}",
                    info.orig_oep_rva,
                    info.stub_entry_rva,
                    info.orig_image_base,
                    info.runtime_fnv64,
                    info.header_fnv64,
                    info.stub_seed
                );
                if info.stolen_oep_len > 0 {
                    println!(
                        "StolenOEP={}B StubRVA=0x{:08x} ResumeRVA=0x{:08x} Bytes={} Insn={}",
                        info.stolen_oep_len,
                        info.stolen_stub_rva,
                        info.stolen_resume_rva,
                        info.stolen_oep_bytes_hex.as_deref().unwrap_or(""),
                        info.stolen_oep_disasm.join(" ; ")
                    );
                }
                println!(
                    "Size={} -> {} bytes ({:.1}%) Resources={} Overlay={}B OrigBLAKE3={}",
                    info.orig_file_size,
                    info.packed_file_size,
                    info.ratio_pct,
                    info.resources_preserved,
                    info.overlay_size,
                    if info.static_meta_present {
                        info.orig_blake3.as_str()
                    } else {
                        "(stripped)"
                    }
                );
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn cmd_verify(args: &[String]) {
    let Some(input) = args.first().map(PathBuf::from) else {
        eprintln!("usage: kiwi-pack verify <packed.exe|dll> [--json]");
        process::exit(2);
    };
    let mut as_json = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "--json" => as_json = true,
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
    }
    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", input.display());
            process::exit(1);
        }
    };
    let is_stripped = inspect_packed(&bytes)
        .map(|i| !i.static_meta_present)
        .unwrap_or(false);
    if is_stripped {
        match verify_payload_integrity(&bytes) {
            Ok(rep) => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                    );
                } else {
                    println!(
                        "OK: payload integrity verified ({} bytes, {} sections, hdr_fnv={}, sec_fnv={}, static_meta=stripped)",
                        rep.packed_size,
                        rep.sections_verified,
                        rep.header_fnv64_verified,
                        rep.per_section_fnv64_verified
                    );
                }
            }
            Err(err) => {
                eprintln!("FAIL: {err}");
                process::exit(1);
            }
        }
        return;
    }

    match verify_packed(&bytes) {
        Ok(rep) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "OK: integrity verified ({} -> {} bytes, BLAKE3={})",
                    rep.packed_size, rep.restored_size, rep.blake3
                );
            }
        }
        Err(err) => {
            eprintln!("FAIL: {err}");
            process::exit(1);
        }
    }
}

fn cmd_diff(args: &[String]) {
    if args.len() < 2 {
        eprintln!("usage: kiwi-pack diff <orig.exe|dll> <packed.exe|dll> [--json]");
        process::exit(2);
    }
    let orig_path = PathBuf::from(&args[0]);
    let packed_path = PathBuf::from(&args[1]);
    let mut as_json = false;
    for flag in &args[2..] {
        match flag.as_str() {
            "--json" => as_json = true,
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
    }

    let orig = match fs::read(&orig_path) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", orig_path.display());
            process::exit(1);
        }
    };
    let packed = match fs::read(&packed_path) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", packed_path.display());
            process::exit(1);
        }
    };

    match diff_pe_bytes(&orig, &packed) {
        Ok(rep) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "Size      : {} -> {} bytes ({:+} B, {:.1}%)",
                    rep.original_size, rep.packed_size, rep.delta_bytes, rep.ratio_pct
                );
                println!(
                    "Entropy   : {:.3} -> {:.3}",
                    rep.orig_entropy, rep.packed_entropy
                );
                println!(
                    "EntryPoint: 0x{:08x} -> 0x{:08x}",
                    rep.orig_oep_rva, rep.packed_ep_rva
                );
                println!(
                    "Sections  : {} -> {}  Overlay: {} B -> {} B",
                    rep.orig_sections.len(),
                    rep.packed_sections.len(),
                    rep.orig_overlay_bytes,
                    rep.packed_overlay_bytes
                );
                if let Some(ref km) = rep.kiwi_meta {
                    if km.stolen_oep_len > 0 {
                        println!(
                            "StolenOEP : {} B @ 0x{:08x} -> 0x{:08x} ({})",
                            km.stolen_oep_len,
                            km.stolen_stub_rva,
                            km.stolen_resume_rva,
                            km.stolen_oep_bytes_hex.as_deref().unwrap_or("")
                        );
                    }
                }
                if let (Some(os), Some(ov), Some(ps), Some(pv)) = (
                    rep.orig_pe_lens_score,
                    &rep.orig_pe_lens_verdict,
                    rep.packed_pe_lens_score,
                    &rep.packed_pe_lens_verdict,
                ) {
                    println!("pe-lens   : {os}/100 ({ov}) -> {ps}/100 ({pv})");
                }
                for d in &rep.directories {
                    println!(
                        "  {:<13} orig=0x{:08x} ({} B) -> packed=0x{:08x} ({} B)",
                        d.name, d.orig_rva, d.orig_size, d.packed_rva, d.packed_size
                    );
                }
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn cmd_bench(args: &[String]) {
    let Some(input) = args.first().map(PathBuf::from) else {
        eprintln!("usage: kiwi-pack bench <sample.exe|dll> [--json]");
        process::exit(2);
    };
    let mut as_json = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "--json" => as_json = true,
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
    }
    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", input.display());
            process::exit(1);
        }
    };
    match bench_pe(&bytes) {
        Ok(rep) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "Target : {} ({} B, {}, entropy={:.3})",
                    input.display(),
                    rep.input_size,
                    if rep.is_dll { "PE32+ DLL" } else { "PE32+ EXE" },
                    rep.orig_entropy
                );
                println!(
                    "{:<22} {:>10} {:>7} {:>8} {:>9} {:>7} {:>8}",
                    "Preset", "Packed", "Ratio", "Pack ms", "Verify ms", "Ent.", "pe-lens"
                );
                for e in &rep.entries {
                    let score = match (e.pe_lens_score, &e.pe_lens_verdict) {
                        (Some(s), Some(v)) => format!("{s} {v}"),
                        _ => "n/a".to_string(),
                    };
                    println!(
                        "{:<22} {:>10} {:>6.1}% {:>8.1} {:>9.1} {:>7.3} {:>8}",
                        e.preset,
                        e.packed_size,
                        e.ratio_pct,
                        e.pack_ms,
                        e.verify_ms,
                        e.entropy,
                        score
                    );
                }
                println!(
                    "Best   : {} ({} B, {:.1}%)",
                    rep.best_preset, rep.best_size, rep.best_ratio_pct
                );
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn cmd_batch(args: &[String]) {
    let Some(input_dir) = args.first().map(PathBuf::from) else {
        eprintln!("usage: kiwi-pack batch <dir> --out-dir <dir> [--preset <name>] [--seed N] [--recursive] [--json]");
        process::exit(2);
    };
    let mut out_dir: Option<PathBuf> = None;
    let mut preset = "hc+bcj+delta".to_string();
    let mut seed: Option<u64> = None;
    let mut recursive = false;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" | "-o" => {
                out_dir = Some(PathBuf::from(require_arg(args, &mut i, "--out-dir")));
            }
            "--preset" => {
                preset = require_arg(args, &mut i, "--preset").to_string();
            }
            "--seed" => {
                let raw = require_arg(args, &mut i, "--seed");
                match parse_u64(raw) {
                    Some(v) => seed = Some(v),
                    None => {
                        eprintln!("error: invalid --seed value '{raw}'");
                        process::exit(2);
                    }
                }
            }
            "--recursive" | "-r" => recursive = true,
            "--json" => as_json = true,
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
        i += 1;
    }

    let Some(out_dir) = out_dir else {
        eprintln!("error: missing required --out-dir <dir>");
        process::exit(2);
    };

    match batch_pack_dir(&input_dir, &out_dir, &preset, seed, recursive) {
        Ok(rep) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "Batch  : {} -> {} (preset={}, files={}, packed={}, skipped={}, failed={})",
                    rep.input_dir,
                    rep.output_dir,
                    rep.preset,
                    rep.total_files,
                    rep.packed_files,
                    rep.skipped_files,
                    rep.failed_files
                );
                println!(
                    "{:<28} {:>10} {:>10} {:>7} {:<22} {:>8} {:>9}",
                    "File", "Orig", "Packed", "Ratio", "Codecs", "Pack ms", "Verify ms"
                );
                for it in &rep.items {
                    if it.status == "ok" {
                        println!(
                            "{:<28} {:>10} {:>10} {:>6.1}% {:<22} {:>8.1} {:>9.1}",
                            it.file,
                            it.orig_size,
                            it.packed_size,
                            it.ratio_pct,
                            it.codecs.join("+"),
                            it.pack_ms,
                            it.verify_ms
                        );
                    } else {
                        println!(
                            "{:<28} {:>10} {:>10} {:>7} {:<22}",
                            it.file,
                            it.orig_size,
                            "-",
                            it.status,
                            it.error.as_deref().unwrap_or("")
                        );
                    }
                }
                println!(
                    "Total  : {} -> {} bytes ({:.1}%, pack={:.1} ms, verify={:.1} ms)",
                    rep.total_orig_bytes,
                    rep.total_packed_bytes,
                    rep.total_ratio_pct,
                    rep.total_pack_ms,
                    rep.total_verify_ms
                );
            }
            if rep.failed_files > 0 {
                process::exit(1);
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn parse_u64(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}
