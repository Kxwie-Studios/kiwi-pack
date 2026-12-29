use std::io::{Read, Write};
use std::net::TcpStream;

use kiwi_pack::compress::{
    apply_stream_mask, bcj_x64_decode, bcj_x64_encode, lz4_compress_block,
    lz4_compress_block_with_level, lz4_decompress_block, section_stream_key,
};
use kiwi_pack::diff::diff_pe_bytes;
use kiwi_pack::html_report::render_pack_report_html;
use kiwi_pack::packer::{
    disassemble_packed_stub, inspect_packed, pack_pe, unpack_pe, verify_packed,
};
use kiwi_pack::pe::{
    write_u16_le, write_u32_le, write_u64_le, ParsedPe64, DIR_BASERELOC, DIR_RESOURCE,
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,
    IMAGE_FILE_RELOCS_STRIPPED,
};
use kiwi_pack::server::start_background_server;
use kiwi_pack::stub::build_x64_unpacker_stub;
use kiwi_pack::{CompressionLevel, PackOptions};

#[test]
fn bcj_x64_filter_is_bijective_and_improves_call_heavy_compression() {
    let mut code = Vec::new();
    let target_off = 0x1000i32;
    for i in 0..120i32 {
        let cur = code.len() as i32;
        code.push(if i % 3 == 0 { 0xE9 } else { 0xE8 });
        let rel = target_off.wrapping_sub(cur + 5);
        code.extend_from_slice(&rel.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x89, 0xC7, 0x90]);
    }
    let orig = code.clone();
    let plain_len = lz4_compress_block_with_level(&orig, CompressionLevel::Hc).len();
    bcj_x64_encode(&mut code);
    let bcj_len = lz4_compress_block_with_level(&code, CompressionLevel::Hc).len();
    assert!(
        bcj_len < plain_len,
        "BCJ ({bcj_len}) should shrink call-heavy code vs plain LZ4-HC ({plain_len})"
    );
    bcj_x64_decode(&mut code);
    assert_eq!(code, orig);

    let mut prng: Vec<u8> = (0..4096usize)
        .map(|i| ((i.wrapping_mul(1_103_515_245).wrapping_add(12345)) >> 8) as u8)
        .collect();
    let prng_orig = prng.clone();
    bcj_x64_encode(&mut prng);
    bcj_x64_decode(&mut prng);
    assert_eq!(prng, prng_orig);
}

#[test]
fn local_ui_server_enforces_loopback_host_csp_and_csrf() {
    let srv = start_background_server(0, None).expect("loopback server should bind");
    let addr = srv.addr;

    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /api/state HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"));
    }

    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(
            format!(
                "POST /api/pack HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"));
    }

    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port()).as_bytes(),
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(resp.contains("X-Frame-Options: DENY"));
        assert!(resp.contains("Content-Security-Policy:"));
    }

    srv.stop();
}

#[test]
fn lz4_fast_hc_and_stream_cipher_round_trip() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        b"hi".to_vec(),
        b"short literal".to_vec(),
        vec![0x41u8; 4096],
        (0u8..=255).cycle().take(12_000).collect(),
        (0..20_000usize)
            .map(|i| ((i.wrapping_mul(2_654_435_761) >> 24) & 0xFF) as u8)
            .collect(),
        {
            let mut mixed = Vec::new();
            for chunk in 0..80u8 {
                mixed.extend_from_slice(b"KIWI_PACK_REPEAT_HEADER_BLOCK_");
                mixed.push(chunk);
                mixed.extend_from_slice(b"EXTRA_COMMON_SUFFIX_PATTERN_0123456789_");
                mixed.extend((0..32u8).map(|x| x.wrapping_mul(chunk.wrapping_add(3))));
            }
            mixed
        },
    ];

    for (idx, data) in cases.iter().enumerate() {
        for level in [CompressionLevel::Fast, CompressionLevel::Hc] {
            let mut comp = lz4_compress_block_with_level(data, level);
            let decomp = lz4_decompress_block(&comp, data.len()).expect("lz4 decode should match");
            assert_eq!(&decomp, data, "lz4 {level:?} mismatch on case {idx}");

            let key = section_stream_key(0xCAFE_BABE_1234_5678, idx as u64);
            apply_stream_mask(&mut comp, key);
            apply_stream_mask(&mut comp, key);
            let decomp2 =
                lz4_decompress_block(&comp, data.len()).expect("post-xor decode should match");
            assert_eq!(&decomp2, data, "xor round-trip mismatch on case {idx}");
        }
    }

    let structured = &cases[6];
    let fast_len = lz4_compress_block(structured).len();
    let hc_len = lz4_compress_block_with_level(structured, CompressionLevel::Hc).len();
    assert!(
        hc_len <= fast_len,
        "HC ({hc_len}) should be <= Fast ({fast_len})"
    );
}

#[test]
fn lz4_malformed_inputs_reject_without_oom() {
    assert!(lz4_decompress_block(&[0xF0, 0xFF, 0xFF, 0xFF], 64).is_err());
    assert!(lz4_decompress_block(&[0x10, 0x41], usize::MAX).is_err());
    assert!(lz4_decompress_block(&[0x10, 0x41, 0x00, 0x00], 64).is_err());
    assert!(lz4_decompress_block(&[0x1F, 0x41, 0x01, 0x00, 0xFF, 0xFF, 0xFF], 32).is_err());
    assert!(lz4_decompress_block(&[0x00], 0).is_err());
}

#[test]
fn stub_machine_code_disassembles_cleanly() {
    let stub = build_x64_unpacker_stub(0x8000, 0x8200).expect("stub assembly should succeed");
    assert!(stub.len() > 300 && stub.len() < 1536);
    let insns = pe_lens::disasm::disassemble_entry(&stub, 0x8200, 0x1_4000_0000, true, 512);
    assert!(!insns.is_empty());
    let has_jmp_rax = insns
        .iter()
        .any(|i| i.mnemonic == "jmp" && i.operands == "rax");
    assert!(has_jmp_rax, "stub must end with jmp rax to OEP");
}

fn build_synthetic_pe64() -> Vec<u8> {
    let mut img = vec![0u8; 0x1000];
    write_u16_le(&mut img, 0x00, 0x5A4D);
    write_u32_le(&mut img, 0x3C, 0x80);

    let pe = 0x80usize;
    write_u32_le(&mut img, pe, 0x0000_4550);
    let coff = pe + 4;
    write_u16_le(&mut img, coff, 0x8664);
    write_u16_le(&mut img, coff + 2, 2);
    write_u16_le(&mut img, coff + 16, 0xF0);
    write_u16_le(&mut img, coff + 18, 0x0022);

    let opt = coff + 20;
    write_u16_le(&mut img, opt, 0x020B);
    write_u32_le(&mut img, opt + 16, 0x1000);
    write_u64_le(&mut img, opt + 24, 0x0000_0001_4000_0000);
    write_u32_le(&mut img, opt + 32, 0x1000);
    write_u32_le(&mut img, opt + 36, 0x0200);
    write_u16_le(&mut img, opt + 40, 6);
    write_u16_le(&mut img, opt + 48, 6);
    write_u32_le(&mut img, opt + 56, 0x3000);
    write_u32_le(&mut img, opt + 60, 0x0400);
    write_u16_le(&mut img, opt + 68, 3);
    write_u16_le(&mut img, opt + 70, 0x8160);
    write_u32_le(&mut img, opt + 108, 16);

    let s0 = opt + 0xF0;
    img[s0..s0 + 5].copy_from_slice(b".text");
    write_u32_le(&mut img, s0 + 8, 0x0600);
    write_u32_le(&mut img, s0 + 12, 0x1000);
    write_u32_le(&mut img, s0 + 16, 0x0600);
    write_u32_le(&mut img, s0 + 20, 0x0400);
    write_u32_le(&mut img, s0 + 36, 0x6000_0020);

    let s1 = s0 + 40;
    img[s1..s1 + 6].copy_from_slice(b".rdata");
    write_u32_le(&mut img, s1 + 8, 0x0600);
    write_u32_le(&mut img, s1 + 12, 0x2000);
    write_u32_le(&mut img, s1 + 16, 0x0600);
    write_u32_le(&mut img, s1 + 20, 0x0A00);
    write_u32_le(&mut img, s1 + 36, 0x4000_0040);

    for b in &mut img[0x0400..0x0A00] {
        *b = 0x90;
    }
    img[0x0400] = 0xC3;
    for (i, b) in img[0x0A00..0x1000].iter_mut().enumerate() {
        *b = b"SYNTHETIC_RDATA_PATTERN_"[i % 24];
    }
    img
}

#[test]
fn synthetic_pe_pack_inspect_unpack_diff_html_and_tamper_reject() {
    let mut orig = build_synthetic_pe64();
    orig.extend_from_slice(b"KIWI_OVERLAY_PAYLOAD_9876543210");
    let opts = PackOptions {
        encrypt: true,
        seed: Some(0x1337_C0DE),
        allow_expansion: true,
        level: CompressionLevel::Hc,
        bcj: true,
        keep_resources: true,
        preserve_overlay: true,
    };

    let (mut packed, rep) = pack_pe(&orig, &opts).expect("pack should succeed");
    assert!(rep.encrypted);
    assert!(rep.checksum_valid);
    assert!(rep.overlay_preserved);
    assert_eq!(rep.overlay_bytes, b"KIWI_OVERLAY_PAYLOAD_9876543210".len());
    assert!(packed.ends_with(b"KIWI_OVERLAY_PAYLOAD_9876543210"));
    assert_eq!(rep.original_oep_rva, 0x1000);
    let dis = disassemble_packed_stub(&packed, 128).expect("stub disasm should succeed");
    assert!(!dis.is_empty());

    let html = render_pack_report_html("synthetic.exe", &rep);
    assert!(html.contains("Virtual Address Layout"));
    assert!(html.contains("LZ4-HC"));

    let diff = diff_pe_bytes(&orig, &packed).expect("diff should succeed");
    assert_eq!(diff.orig_oep_rva, 0x1000);
    assert!(diff.kiwi_meta.is_some());

    let info = inspect_packed(&packed).expect("inspect should parse KIWIPK01");
    assert_eq!(info.magic, "KIWIPK01");
    assert_eq!(info.section_count, 2);
    assert!(info.encrypted);
    assert!(info.lz4_hc);
    assert!(info.overlay_appended);

    let (restored, unp) = unpack_pe(&packed).expect("static unpack should succeed");
    assert!(unp.integrity_verified);
    assert_eq!(restored, orig);

    let pe = ParsedPe64::parse(&packed).expect("parse packed");
    let data_off = pe
        .rva_to_offset(info.sections[0].comp_rva, packed.len())
        .expect("comp_rva offset");
    packed[data_off] ^= 0x55;
    assert!(verify_packed(&packed).is_err());
}

#[test]
fn header_edge_cases_force_integrity_non_aslr_compact_dirs_and_rsrc() {
    let mut non_aslr = build_synthetic_pe64();
    let coff = 0x84;
    let opt = 0x98;
    write_u16_le(
        &mut non_aslr,
        coff + 18,
        0x0022 | IMAGE_FILE_RELOCS_STRIPPED,
    );
    write_u16_le(
        &mut non_aslr,
        opt + 70,
        0x8160 | IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,
    );
    write_u32_le(&mut non_aslr, opt + 108, 12);
    non_aslr[0x0380..0x0390].copy_from_slice(b"HEADER_GAP_BYTES");

    let (packed, rep) = pack_pe(&non_aslr, &PackOptions::default()).expect("pack non-ASLR");
    assert!(!rep.aslr_enabled);
    let parsed_packed = ParsedPe64::parse(&packed).expect("parse packed");
    assert_eq!(
        parsed_packed.dll_characteristics & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,
        0
    );
    assert_eq!(
        parsed_packed.dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,
        0
    );
    assert_eq!(parsed_packed.data_dirs[DIR_BASERELOC].rva, 0);
    let (restored, _) = unpack_pe(&packed).expect("lossless unpack with header gap");
    assert_eq!(restored, non_aslr);

    let mut with_rsrc = build_synthetic_pe64();
    let rsrc_off = 0x0A00usize;
    with_rsrc[rsrc_off..rsrc_off + 0x200].fill(0);
    let manifest = b"<assembly manifestVersion=\"1.0\"/>";
    write_u16_le(&mut with_rsrc, rsrc_off + 14, 1);
    write_u32_le(&mut with_rsrc, rsrc_off + 16, 24);
    write_u32_le(&mut with_rsrc, rsrc_off + 20, 0x8000_0018);

    write_u16_le(&mut with_rsrc, rsrc_off + 0x18 + 14, 1);
    write_u32_le(&mut with_rsrc, rsrc_off + 0x18 + 16, 1);
    write_u32_le(&mut with_rsrc, rsrc_off + 0x18 + 20, 0x8000_0030);

    write_u16_le(&mut with_rsrc, rsrc_off + 0x30 + 14, 1);
    write_u32_le(&mut with_rsrc, rsrc_off + 0x30 + 16, 0x0409);
    write_u32_le(&mut with_rsrc, rsrc_off + 0x30 + 20, 0x0048);

    write_u32_le(&mut with_rsrc, rsrc_off + 0x48, 0x2060);
    write_u32_le(&mut with_rsrc, rsrc_off + 0x4C, manifest.len() as u32);
    with_rsrc[rsrc_off + 0x60..rsrc_off + 0x60 + manifest.len()].copy_from_slice(manifest);

    let rsrc_dir_off = opt + 112 + DIR_RESOURCE * 8;
    write_u32_le(&mut with_rsrc, rsrc_dir_off, 0x2000);
    write_u32_le(&mut with_rsrc, rsrc_dir_off + 4, 0x0200);

    let (rsrc_packed, rsrc_rep) = pack_pe(&with_rsrc, &PackOptions::default()).expect("pack rsrc");
    assert!(rsrc_rep.resources_preserved);
    assert!(rsrc_rep.resource_bytes >= manifest.len());
    let pp = ParsedPe64::parse(&rsrc_packed).expect("parse packed rsrc");
    assert_ne!(pp.data_dirs[DIR_RESOURCE].rva, 0);
    assert!(pp.sections.iter().any(|s| s.name == ".kiwipr"));
    assert!(rsrc_packed.windows(manifest.len()).any(|w| w == manifest));
    let (rsrc_restored, _) = unpack_pe(&rsrc_packed).expect("lossless unpack rsrc");
    assert_eq!(rsrc_restored, with_rsrc);
}

#[test]
fn raw_bypass_prevents_incompressible_expansion() {
    let mut orig = build_synthetic_pe64();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    for b in &mut orig[0x0A00..0x1000] {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *b = (state >> 56) as u8;
    }
    let (packed, rep) = pack_pe(&orig, &PackOptions::default()).expect("pack random section");
    assert!(rep.sections[1].stored_raw);
    assert_eq!(rep.sections[1].compressed_size, rep.sections[1].raw_size);
    let (restored, _) = unpack_pe(&packed).expect("unpack raw bypass");
    assert_eq!(restored, orig);
}

#[test]
fn cli_rejects_unknown_flags_and_supports_diff_verify_json() {
    use std::fs;
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_kiwi-pack");
    let tmp = std::env::temp_dir().join(format!("kiwi_pack_cli_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp");
    let orig_p = tmp.join("in.exe");
    let pack_p = tmp.join("out.exe");
    let html_p = tmp.join("rep.html");
    fs::write(&orig_p, build_synthetic_pe64()).expect("write orig");

    let bad = Command::new(bin)
        .args(["pack"])
        .arg(&orig_p)
        .args(["--bogus-flag"])
        .output()
        .expect("run cli");
    assert!(!bad.status.success());

    let ok = Command::new(bin)
        .args(["pack"])
        .arg(&orig_p)
        .args(["--out"])
        .arg(&pack_p)
        .args([
            "--level",
            "hc",
            "--encrypt",
            "--seed",
            "42",
            "--verify",
            "--report",
        ])
        .arg(&html_p)
        .output()
        .expect("run cli pack");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(html_p.exists());

    let ver = Command::new(bin)
        .args(["verify"])
        .arg(&pack_p)
        .args(["--json"])
        .output()
        .expect("run cli verify");
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("\"integrity_verified\": true"));

    let diff = Command::new(bin)
        .args(["diff"])
        .arg(&orig_p)
        .arg(&pack_p)
        .args(["--json"])
        .output()
        .expect("run cli diff");
    assert!(diff.status.success());
    assert!(String::from_utf8_lossy(&diff.stdout).contains("\"orig_oep_rva\""));

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(windows)]
#[test]
fn live_windows_pack_execute_unwind_threads_overlay_and_hc_ratio() {
    use std::fs;
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("kiwi_pack_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    let src_path = tmp.join("sample_target.rs");
    let orig_exe = tmp.join("sample_target.exe");
    let packed_fast = tmp.join("sample_fast.exe");
    let packed_hc = tmp.join("sample_hc.exe");
    let packed_enc = tmp.join("sample_enc.exe");

    let sample_code = r#"
use std::cell::Cell;
use std::collections::BTreeMap;
use std::panic;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

thread_local! {
    static LOCAL_ACC: Cell<u64> = const { Cell::new(0x1357_2468) };
}

static DROPS: AtomicUsize = AtomicUsize::new(0);

struct DropGuard;
impl Drop for DropGuard {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn trigger_unwind(depth: u32) -> u32 {
    let _g = DropGuard;
    if depth == 0 {
        panic!("expected_unwind_payload");
    }
    trigger_unwind(depth - 1)
}

fn main() {
    let mut map = BTreeMap::new();
    for i in 0u32..32 {
        map.insert(format!("k{i:02}"), i.wrapping_mul(0x9E37_79B9) ^ 0x5A5A_1234);
    }
    let joined: String = map.iter().map(|(k, v)| format!("{k}={v:08x};")).collect();
    let digest = crc32(joined.as_bytes());

    let caught = panic::catch_unwind(|| trigger_unwind(3)).is_err();
    let drop_cnt = DROPS.load(Ordering::SeqCst);

    let mut handles = Vec::new();
    for t in 0u64..4 {
        handles.push(thread::spawn(move || {
            LOCAL_ACC.with(|c| {
                let v = c.get() ^ (t.wrapping_mul(0x9E37_79B9));
                c.set(v);
                c.get()
            })
        }));
    }
    let mut tls_xor = 0u64;
    for h in handles {
        tls_xor ^= h.join().unwrap();
    }

    let exe_bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let ov_tag = b"KIWI_LIVE_OVERLAY_CANARY_2026";
    let has_overlay = exe_bytes.ends_with(ov_tag);

    let secret = "KIWI_PACK_RUNTIME_CANARY_8842";
    println!(
        "canary={secret} crc={digest:08x} unwind={caught}:{drop_cnt} tls={tls_xor:016x} ov={has_overlay}"
    );
}
"#;
    fs::write(&src_path, sample_code).expect("write sample source");

    let compile = Command::new("rustc")
        .args(["-O", "-o"])
        .arg(&orig_exe)
        .arg(&src_path)
        .output()
        .expect("invoke rustc");
    assert!(
        compile.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let mut orig_bytes = fs::read(&orig_exe).expect("read original exe");
    orig_bytes.extend_from_slice(b"KIWI_LIVE_OVERLAY_CANARY_2026");
    fs::write(&orig_exe, &orig_bytes).expect("write overlay exe");

    let base_run = Command::new(&orig_exe).output().expect("run original exe");
    assert!(base_run.status.success());
    let expected_stdout = String::from_utf8_lossy(&base_run.stdout).into_owned();
    assert!(expected_stdout.contains("unwind=true:4"));
    assert!(expected_stdout.contains("ov=true"));

    let (fast_bytes, fast_rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: false,
            seed: None,
            allow_expansion: false,
            level: CompressionLevel::Fast,
            bcj: false,
            keep_resources: true,
            preserve_overlay: true,
        },
    )
    .expect("fast pack");
    let (hc_bytes, hc_rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: false,
            seed: None,
            allow_expansion: false,
            level: CompressionLevel::Hc,
            bcj: true,
            keep_resources: true,
            preserve_overlay: true,
        },
    )
    .expect("hc pack");
    assert!(
        hc_rep.bcj_enabled,
        "BCJ should improve real x64 .text compression"
    );
    assert!(
        hc_rep.packed_size < fast_rep.packed_size,
        "HC+BCJ ({}) should shrink vs Fast ({})",
        hc_rep.packed_size,
        fast_rep.packed_size
    );
    assert!(hc_rep.checksum_valid);
    assert!(hc_rep.overlay_preserved);

    fs::write(&packed_fast, &fast_bytes).expect("write fast");
    fs::write(&packed_hc, &hc_bytes).expect("write hc");

    for p in [&packed_fast, &packed_hc] {
        let run = Command::new(p).output().expect("execute packed exe");
        assert!(
            run.status.success(),
            "{} failed with {:?}: {}",
            p.display(),
            run.status.code(),
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&run.stdout), expected_stdout);
    }

    let (enc_bytes, enc_rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: true,
            seed: Some(0x2026_0419),
            allow_expansion: false,
            level: CompressionLevel::Hc,
            bcj: true,
            keep_resources: true,
            preserve_overlay: true,
        },
    )
    .expect("encrypted hc pack");
    assert!(enc_rep.packed_size < enc_rep.original_size);
    assert!(!enc_bytes
        .windows(b"KIWI_PACK_RUNTIME_CANARY_8842".len())
        .any(|w| w == b"KIWI_PACK_RUNTIME_CANARY_8842"));
    fs::write(&packed_enc, &enc_bytes).expect("write packed enc");

    let enc_run = Command::new(&packed_enc)
        .output()
        .expect("execute encrypted packed exe");
    assert!(
        enc_run.status.success(),
        "encrypted packed exe failed with {:?}: {}",
        enc_run.status.code(),
        String::from_utf8_lossy(&enc_run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&enc_run.stdout), expected_stdout);

    let (restored, unp) = unpack_pe(&enc_bytes).expect("static unpack should restore overlay too");
    assert!(unp.integrity_verified);
    assert_eq!(restored, orig_bytes);

    let _ = fs::remove_dir_all(&tmp);
}
