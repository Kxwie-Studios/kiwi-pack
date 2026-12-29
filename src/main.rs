#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use kiwi_pack::diff::diff_pe_bytes;
use kiwi_pack::html_report::render_pack_report_html;
use kiwi_pack::packer::{inspect_packed, pack_pe, unpack_pe, verify_packed};
use kiwi_pack::server::run_ui_server;
use kiwi_pack::{CompressionLevel, PackOptions};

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
        other => {
            eprintln!("unknown subcommand: {other}");
            print_help();
            process::exit(2);
        }
    }
}

fn print_help() {
    println!(
        "kiwi-pack {} - Transparent W^X PE32+ executable compressor and static unpacker

USAGE:
  kiwi-pack                                  Launch local desktop workbench UI
  kiwi-pack ui [sample.exe] [--port N] [--browser] [--no-open]
  kiwi-pack pack <in.exe> --out <packed.exe> [--level fast|hc] [--no-bcj] [--encrypt] [--seed N]
                 [--no-resources] [--no-overlay] [--no-expand] [--force] [--verify]
                 [--report report.html] [--json]
  kiwi-pack unpack <packed.exe> --out <restored.exe> [--json]
  kiwi-pack info <packed.exe> [--json]
  kiwi-pack verify <packed.exe> [--json]
  kiwi-pack diff <orig.exe> <packed.exe> [--json]",
        env!("CARGO_PKG_VERSION")
    );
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
        eprintln!("usage: kiwi-pack pack <in.exe> --out <packed.exe> [options]");
        process::exit(2);
    };

    let mut out_path: Option<PathBuf> = None;
    let mut report_html: Option<PathBuf> = None;
    let mut encrypt = false;
    let mut seed: Option<u64> = None;
    let mut level = CompressionLevel::Hc;
    let mut bcj = true;
    let mut keep_resources = true;
    let mut preserve_overlay = true;
    let mut allow_expansion = true;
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
                level = match raw {
                    "fast" => CompressionLevel::Fast,
                    "hc" => CompressionLevel::Hc,
                    other => {
                        eprintln!("error: invalid --level '{other}' (expected 'fast' or 'hc')");
                        process::exit(2);
                    }
                };
            }
            "--bcj" => bcj = true,
            "--no-bcj" => bcj = false,
            "--encrypt" => encrypt = true,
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
            "--keep-resources" => keep_resources = true,
            "--no-resources" => keep_resources = false,
            "--keep-overlay" => preserve_overlay = true,
            "--no-overlay" => preserve_overlay = false,
            "--no-expand" => allow_expansion = false,
            "--force" => allow_expansion = true,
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
        input.with_file_name(format!("{stem}.packed.exe"))
    });

    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", input.display());
            process::exit(1);
        }
    };

    let opts = PackOptions {
        encrypt,
        seed,
        allow_expansion,
        level,
        bcj,
        keep_resources,
        preserve_overlay,
    };

    match pack_pe(&bytes, &opts) {
        Ok((packed, report)) => {
            if verify_after {
                if let Err(err) = verify_packed(&packed) {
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
                println!("Packed {} -> {}", input.display(), out_path.display());
                println!(
                    "Size    : {} -> {} bytes ({:.1}%, level={:?}, bcj={}, encrypt={})",
                    report.original_size,
                    report.packed_size,
                    report.ratio_pct,
                    report.compression_level,
                    report.bcj_enabled,
                    report.encrypted
                );
                println!(
                    "Stub    : OEP 0x{:08x} -> Stub 0x{:08x} ({} B, W^X {sec_names})",
                    report.original_oep_rva, report.stub_entry_rva, report.stub_code_size
                );
                if let (Some(score), Some(verdict)) =
                    (&report.pe_lens_score, &report.pe_lens_verdict)
                {
                    println!(
                        "Checks  : pe-lens={score}/100 ({verdict}) checksum={} rsrc={} tls={} overlay={}B",
                        report.checksum_valid,
                        report.resources_preserved,
                        report.static_tls_bridged,
                        report.overlay_bytes
                    );
                }
                println!(
                    "BLAKE3  : orig={} packed={}",
                    report.original_blake3, report.packed_blake3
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
        eprintln!("usage: kiwi-pack unpack <packed.exe> --out <restored.exe> [--json]");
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
    let out_path = out_path.unwrap_or_else(|| PathBuf::from("restored.exe"));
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
        eprintln!("usage: kiwi-pack info <packed.exe> [--json]");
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
                println!(
                    "Magic={} Encrypted={} LZ4HC={} BCJ={} Resources={} Overlay={}B Sections={} Stub={}B",
                    info.magic,
                    info.encrypted,
                    info.lz4_hc,
                    info.bcj_enabled,
                    info.resources_preserved,
                    info.overlay_size,
                    info.section_count,
                    info.stub_code_size
                );
                println!(
                    "OEP=0x{:08x} StubEP=0x{:08x} OrigBase=0x{:016x}",
                    info.orig_oep_rva, info.stub_entry_rva, info.orig_image_base
                );
                println!(
                    "Size={} -> {} bytes ({:.1}%) OrigBLAKE3={}",
                    info.orig_file_size, info.packed_file_size, info.ratio_pct, info.orig_blake3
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
        eprintln!("usage: kiwi-pack verify <packed.exe> [--json]");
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
        eprintln!("usage: kiwi-pack diff <orig.exe> <packed.exe> [--json]");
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

fn parse_u64(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}
