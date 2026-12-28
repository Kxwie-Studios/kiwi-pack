#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use kiwi_pack::html_report::render_pack_report_html;
use kiwi_pack::packer::{inspect_packed, pack_pe, unpack_pe, verify_packed};
use kiwi_pack::PackOptions;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return;
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => print_help(),
        "-V" | "--version" | "version" => println!("kiwi-pack {}", env!("CARGO_PKG_VERSION")),
        "pack" => cmd_pack(&args[1..]),
        "unpack" => cmd_unpack(&args[1..]),
        "info" => cmd_info(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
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
  kiwi-pack pack <in.exe> --out <packed.exe> [--encrypt] [--seed N] [--report report.html] [--json]
  kiwi-pack unpack <packed.exe> --out <restored.exe> [--json]
  kiwi-pack info <packed.exe> [--json]
  kiwi-pack verify <packed.exe>",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_pack(args: &[String]) {
    let Some(input) = args.first().map(PathBuf::from) else {
        eprintln!("usage: kiwi-pack pack <in.exe> --out <packed.exe> [--encrypt] [--seed N] [--report report.html] [--json]");
        process::exit(2);
    };

    let mut out_path: Option<PathBuf> = None;
    let mut report_html: Option<PathBuf> = None;
    let mut encrypt = false;
    let mut seed: Option<u64> = None;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_path = args.get(i).map(PathBuf::from);
            }
            "--report" => {
                i += 1;
                report_html = args.get(i).map(PathBuf::from);
            }
            "--encrypt" => encrypt = true,
            "--seed" => {
                i += 1;
                seed = args.get(i).and_then(|s| parse_u64(s));
            }
            "--json" => as_json = true,
            _ => {}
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
        allow_expansion: true,
    };

    match pack_pe(&bytes, &opts) {
        Ok((packed, report)) => {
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
                println!("Packed {} -> {}", input.display(), out_path.display());
                println!(
                    "Size    : {} -> {} bytes ({:.1}%)",
                    report.original_size, report.packed_size, report.ratio_pct
                );
                println!(
                    "Stub    : OEP 0x{:08x} -> Stub 0x{:08x} ({} B, W^X .kiwip0/.kiwip1/.kiwipd)",
                    report.original_oep_rva, report.stub_entry_rva, report.stub_code_size
                );
                println!("BLAKE3  : orig={} packed={}", report.original_blake3, report.packed_blake3);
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
                i += 1;
                out_path = args.get(i).map(PathBuf::from);
            }
            "--json" => as_json = true,
            _ => {}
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
    let as_json = args.iter().any(|a| a == "--json");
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
                    "Magic={} Encrypted={} Sections={} Stub={}B",
                    info.magic, info.encrypted, info.section_count, info.stub_code_size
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
        eprintln!("usage: kiwi-pack verify <packed.exe>");
        process::exit(2);
    };
    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", input.display());
            process::exit(1);
        }
    };
    match verify_packed(&bytes) {
        Ok(rep) => println!(
            "OK: integrity verified ({} -> {} bytes, BLAKE3={})",
            rep.packed_size, rep.restored_size, rep.blake3
        ),
        Err(err) => {
            eprintln!("FAIL: {err}");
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
