use std::io::{Read, Write};
use std::net::TcpStream;

use kiwi_pack::bench::bench_pe;
use kiwi_pack::compress::{
    apply_arx_stream_mask, apply_stream_mask, bcj_x64_decode, bcj_x64_encode, bcj_x64_jcc_decode,
    bcj_x64_jcc_encode, fnv1a_64_update, lz4_compress_block, lz4_compress_block_with_level,
    lz4_decompress_block, section_stream_key, FNV64_OFFSET,
};
use kiwi_pack::diff::diff_pe_bytes;
use kiwi_pack::html_report::render_pack_report_html;
use kiwi_pack::packer::{
    disassemble_packed_stub, inspect_packed, pack_pe, unpack_pe, verify_packed,
};
use kiwi_pack::pe::{
    write_u16_le, write_u32_le, write_u64_le, ParsedPe64, DIR_BASERELOC, DIR_RESOURCE,
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,
    IMAGE_FILE_DLL, IMAGE_FILE_RELOCS_STRIPPED,
};
use kiwi_pack::server::start_background_server;
use kiwi_pack::stub::build_x64_unpacker_stub;
use kiwi_pack::{CompressionLevel, PackOptions, StreamCipher};

#[test]
fn bcj_x64_and_jcc_filters_are_bijective_and_improve_compression() {
    let mut code = Vec::new();
    let target_off = 0x1000i32;
    for i in 0..120i32 {
        let cur = code.len() as i32;
        if i % 2 == 0 {
            code.push(0x0F);
            code.push(0x84 + ((i as u8) & 1));
            let rel = target_off.wrapping_sub(cur + 6);
            code.extend_from_slice(&rel.to_le_bytes());
        } else {
            code.push(if i % 3 == 0 { 0xE9 } else { 0xE8 });
            let rel = target_off.wrapping_sub(cur + 5);
            code.extend_from_slice(&rel.to_le_bytes());
        }
        code.extend_from_slice(&[0x48, 0x89, 0xC7, 0x90]);
    }
    let orig = code.clone();
    let plain_len = lz4_compress_block_with_level(&orig, CompressionLevel::Hc).len();

    let mut e8_buf = orig.clone();
    bcj_x64_encode(&mut e8_buf);
    let e8_len = lz4_compress_block_with_level(&e8_buf, CompressionLevel::Hc).len();
    bcj_x64_decode(&mut e8_buf);
    assert_eq!(e8_buf, orig);

    let mut jcc_buf = orig.clone();
    bcj_x64_jcc_encode(&mut jcc_buf);
    let jcc_len = lz4_compress_block_with_level(&jcc_buf, CompressionLevel::Hc).len();
    bcj_x64_jcc_decode(&mut jcc_buf);
    assert_eq!(jcc_buf, orig);

    assert!(
        jcc_len < e8_len && e8_len < plain_len,
        "BCJ+Jcc ({jcc_len}) < BCJ ({e8_len}) < plain ({plain_len})"
    );

    let mut prng: Vec<u8> = (0..8192usize)
        .map(|i| ((i.wrapping_mul(1_103_515_245).wrapping_add(12345)) >> 8) as u8)
        .collect();
    let prng_orig = prng.clone();
    bcj_x64_encode(&mut prng);
    bcj_x64_decode(&mut prng);
    assert_eq!(prng, prng_orig);

    bcj_x64_jcc_encode(&mut prng);
    bcj_x64_jcc_decode(&mut prng);
    assert_eq!(prng, prng_orig);

    let mut edge_tail = vec![0x90, 0x0F, 0x84, 0x11, 0x22, 0x33];
    let edge_orig = edge_tail.clone();
    bcj_x64_jcc_encode(&mut edge_tail);
    bcj_x64_jcc_decode(&mut edge_tail);
    assert_eq!(edge_tail, edge_orig);
}

#[test]
fn splitmix64_arx_and_fnv64_round_trip() {
    let mut data: Vec<u8> = (0..2048usize)
        .map(|i| (i.wrapping_mul(37) & 0xFF) as u8)
        .collect();
    let orig = data.clone();
    let key = section_stream_key(0xDEAD_BEEF_CAFE_BABE, 3);
    apply_arx_stream_mask(&mut data, key);
    assert_ne!(data, orig);
    apply_arx_stream_mask(&mut data, key);
    assert_eq!(data, orig);

    let whole = fnv1a_64_update(FNV64_OFFSET, &orig);
    let split = fnv1a_64_update(fnv1a_64_update(FNV64_OFFSET, &orig[..777]), &orig[777..]);
    assert_eq!(whole, split);
}

#[test]
fn local_ui_server_enforces_loopback_host_csp_and_csrf_and_bench() {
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
        assert!(resp.contains(env!("CARGO_PKG_VERSION")));
    }

    {
        let sample = build_synthetic_pe64();
        let mut s = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /api/upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Kiwi-Pack-Token: {}\r\nX-File-Name: sample.exe\r\nContent-Length: {}\r\n\r\n",
            addr.port(),
            srv.csrf,
            sample.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(&sample).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"));
    }

    {
        let mut s = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /api/bench HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Kiwi-Pack-Token: {}\r\nContent-Length: 0\r\n\r\n",
            addr.port(),
            srv.csrf
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(resp.contains("hc+bcj+arx+wipe"));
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
    assert!(stub.len() > 400 && stub.len() < 2048);
    let insns = pe_lens::disasm::disassemble_entry(&stub, 0x8200, 0x1_4000_0000, true, 1024);
    assert!(!insns.is_empty());
    assert!(
        insns
            .iter()
            .any(|i| i.mnemonic == "jmp" && i.operands == "rax"),
        "stub must end with jmp rax to OEP"
    );
    assert!(
        insns.iter().any(|i| i.mnemonic.contains("cmpxchg")),
        "stub must emit atomic cmpxchg once-guard for DLLs"
    );
    assert!(
        insns.iter().any(|i| i.mnemonic.contains("stosb")),
        "stub must emit rep stosb wipe routine"
    );
    assert!(
        insns.iter().any(|i| i.mnemonic == "ret"),
        "stub must emit ret for DLL return paths"
    );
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
fn synthetic_pe_and_dll_pack_inspect_unpack_diff_bench_and_tamper_reject() {
    let mut orig = build_synthetic_pe64();
    orig.extend_from_slice(b"KIWI_OVERLAY_PAYLOAD_9876543210");
    let opts = PackOptions {
        encrypt: true,
        cipher: StreamCipher::Arx,
        seed: Some(0x1337_C0DE),
        allow_expansion: true,
        level: CompressionLevel::Hc,
        bcj: true,
        keep_resources: true,
        preserve_overlay: true,
        runtime_integrity: true,
        wipe_packed: true,
    };

    let (mut packed, rep) = pack_pe(&orig, &opts).expect("pack should succeed");
    assert!(rep.encrypted);
    assert_eq!(rep.cipher, Some(StreamCipher::Arx));
    assert!(rep.runtime_integrity);
    assert_ne!(rep.runtime_fnv64, 0);
    assert!(rep.wipe_packed);
    assert!(!rep.is_dll);
    assert!(rep.checksum_valid);
    assert!(rep.overlay_preserved);
    assert_eq!(rep.overlay_bytes, b"KIWI_OVERLAY_PAYLOAD_9876543210".len());
    assert!(packed.ends_with(b"KIWI_OVERLAY_PAYLOAD_9876543210"));
    assert_eq!(rep.original_oep_rva, 0x1000);
    let dis = disassemble_packed_stub(&packed, 128).expect("stub disasm should succeed");
    assert!(!dis.is_empty());

    let html = render_pack_report_html("synthetic.exe", &rep);
    assert!(html.contains("Virtual Address Layout"));
    assert!(html.contains("SplitMix64-ARX"));
    assert!(html.contains(env!("CARGO_PKG_VERSION")));

    let diff = diff_pe_bytes(&orig, &packed).expect("diff should succeed");
    assert_eq!(diff.orig_oep_rva, 0x1000);
    assert!(diff.kiwi_meta.is_some());

    let bench = bench_pe(&orig).expect("bench should succeed");
    assert_eq!(bench.entries.len(), 4);
    assert!(bench.entries.iter().all(|e| e.verified));

    let info = inspect_packed(&packed).expect("inspect should parse KIWIPK01");
    assert_eq!(info.magic, "KIWIPK01");
    assert_eq!(info.section_count, 2);
    assert!(info.encrypted);
    assert_eq!(info.cipher, Some(StreamCipher::Arx));
    assert!(info.runtime_integrity);
    assert!(info.wipe_packed);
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

    let mut dll = build_synthetic_pe64();
    write_u16_le(&mut dll, 0x84 + 18, 0x0022 | IMAGE_FILE_DLL);
    write_u32_le(&mut dll, 0x98 + 16, 0);
    let (packed_dll, dll_rep) = pack_pe(&dll, &PackOptions::default()).expect("zero-oep dll pack");
    assert!(dll_rep.is_dll);
    assert_eq!(dll_rep.original_oep_rva, 0);
    let (restored_dll, _) = unpack_pe(&packed_dll).expect("lossless dll unpack");
    assert_eq!(restored_dll, dll);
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
fn cli_rejects_unknown_flags_and_supports_diff_verify_bench_json() {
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
            "--cipher",
            "arx",
            "--seed",
            "42",
            "--wipe-packed",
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

    let bench = Command::new(bin)
        .args(["bench"])
        .arg(&orig_p)
        .args(["--json"])
        .output()
        .expect("run cli bench");
    assert!(bench.status.success());
    assert!(String::from_utf8_lossy(&bench.stdout).contains("\"best_preset\""));

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(windows)]
#[test]
fn live_windows_pack_execute_unwind_threads_arx_wipe_and_runtime_tamper() {
    use std::fs;
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("kiwi_pack_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    let src_path = tmp.join("sample_target.rs");
    let orig_exe = tmp.join("sample_target.exe");
    let packed_fast = tmp.join("sample_fast.exe");
    let packed_hc = tmp.join("sample_hc.exe");
    let packed_arx = tmp.join("sample_arx.exe");
    let packed_lcg = tmp.join("sample_lcg.exe");
    let packed_tampered = tmp.join("sample_tampered.exe");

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
            cipher: StreamCipher::Arx,
            seed: None,
            allow_expansion: false,
            level: CompressionLevel::Fast,
            bcj: false,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: false,
        },
    )
    .expect("fast pack");
    let (hc_bytes, hc_rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: false,
            cipher: StreamCipher::Arx,
            seed: None,
            allow_expansion: false,
            level: CompressionLevel::Hc,
            bcj: true,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: false,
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

    let (arx_bytes, arx_rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: true,
            cipher: StreamCipher::Arx,
            seed: Some(0x2026_0419),
            allow_expansion: false,
            level: CompressionLevel::Hc,
            bcj: true,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: true,
        },
    )
    .expect("arx encrypted hc pack");
    assert!(arx_rep.packed_size < arx_rep.original_size);
    assert_eq!(arx_rep.cipher, Some(StreamCipher::Arx));
    assert!(arx_rep.wipe_packed);
    assert!(!arx_bytes
        .windows(b"KIWI_PACK_RUNTIME_CANARY_8842".len())
        .any(|w| w == b"KIWI_PACK_RUNTIME_CANARY_8842"));
    fs::write(&packed_arx, &arx_bytes).expect("write packed arx");

    let arx_run = Command::new(&packed_arx)
        .output()
        .expect("execute arx packed exe");
    assert!(
        arx_run.status.success(),
        "arx packed exe failed with {:?}: {}",
        arx_run.status.code(),
        String::from_utf8_lossy(&arx_run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&arx_run.stdout), expected_stdout);

    let (lcg_bytes, lcg_rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: true,
            cipher: StreamCipher::Lcg,
            seed: Some(0x2026_0419),
            allow_expansion: false,
            level: CompressionLevel::Hc,
            bcj: true,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: false,
        },
    )
    .expect("lcg encrypted hc pack");
    assert_eq!(lcg_rep.cipher, Some(StreamCipher::Lcg));
    fs::write(&packed_lcg, &lcg_bytes).expect("write packed lcg");
    let lcg_run = Command::new(&packed_lcg)
        .output()
        .expect("execute lcg packed exe");
    assert!(lcg_run.status.success());
    assert_eq!(String::from_utf8_lossy(&lcg_run.stdout), expected_stdout);

    let mut tampered = arx_bytes.clone();
    let pe_t = ParsedPe64::parse(&tampered).expect("parse tampered");
    let stub_sec = pe_t.sections.iter().find(|s| s.name == ".kiwip1").unwrap();
    let fnv_off = stub_sec.raw_offset as usize + 144;
    tampered[fnv_off] ^= 0x01;
    fs::write(&packed_tampered, &tampered).expect("write tampered");
    let tam_run = Command::new(&packed_tampered)
        .output()
        .expect("execute tampered exe");
    assert!(
        !tam_run.status.success(),
        "tampered binary must fail runtime FNV-1a64 integrity check"
    );
    assert_eq!(tam_run.status.code(), Some(-1073741790));

    let (restored, unp) = unpack_pe(&arx_bytes).expect("static unpack should restore overlay too");
    assert!(unp.integrity_verified);
    assert_eq!(restored, orig_bytes);

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(windows)]
#[test]
fn live_windows_pack_and_load_pe32_plus_dll_with_exports_threads_and_tamper() {
    use std::fs;
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("kiwi_pack_dll_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    let dll_src = tmp.join("sample_lib.rs");
    let orig_dll = tmp.join("sample_lib.dll");
    let packed_dll = tmp.join("sample_lib.packed.dll");
    let tampered_dll = tmp.join("sample_lib.tampered.dll");
    let host_src = tmp.join("host_loader.rs");
    let host_exe = tmp.join("host_loader.exe");

    let dll_code = r#"
use std::cell::Cell;
use std::panic;

thread_local! {
    static DLL_ACC: Cell<u64> = const { Cell::new(0x1000_2000) };
}

#[no_mangle]
pub extern "C" fn kiwi_add(a: u64, b: u64) -> u64 {
    a.wrapping_mul(31).wrapping_add(b ^ 0x5A5A)
}

#[no_mangle]
pub extern "C" fn kiwi_tls_step(delta: u64) -> u64 {
    DLL_ACC.with(|c| {
        let next = c.get().wrapping_add(delta);
        c.set(next);
        next
    })
}

#[no_mangle]
pub extern "C" fn kiwi_unwind_check() -> u32 {
    if panic::catch_unwind(|| {
        panic!("dll_unwind_test");
    })
    .is_err()
    {
        1
    } else {
        0
    }
}
"#;
    fs::write(&dll_src, dll_code).expect("write dll source");

    let compile_dll = Command::new("rustc")
        .args(["--crate-type", "cdylib", "-O", "-o"])
        .arg(&orig_dll)
        .arg(&dll_src)
        .output()
        .expect("compile cdylib");
    assert!(
        compile_dll.status.success(),
        "rustc cdylib failed: {}",
        String::from_utf8_lossy(&compile_dll.stderr)
    );

    let orig_bytes = fs::read(&orig_dll).expect("read original dll");
    let (packed_bytes, rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: true,
            cipher: StreamCipher::Arx,
            seed: Some(0xD110_2026),
            allow_expansion: false,
            level: CompressionLevel::Hc,
            bcj: true,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: true,
        },
    )
    .expect("pack cdylib dll");
    assert!(rep.is_dll);
    assert!(rep.packed_size < rep.original_size);
    assert!(rep.checksum_valid);
    fs::write(&packed_dll, &packed_bytes).expect("write packed dll");

    let (restored, unp) = unpack_pe(&packed_bytes).expect("lossless unpack dll");
    assert!(unp.integrity_verified);
    assert_eq!(restored, orig_bytes);

    let mut bad_dll = packed_bytes.clone();
    let pe_bad = ParsedPe64::parse(&bad_dll).expect("parse packed dll");
    let stub_sec = pe_bad
        .sections
        .iter()
        .find(|s| s.name == ".kiwip1")
        .unwrap();
    bad_dll[stub_sec.raw_offset as usize + 144] ^= 0x80;
    fs::write(&tampered_dll, &bad_dll).expect("write tampered dll");

    let host_code = r#"
use std::ffi::CString;
use std::thread;

type HModule = *mut core::ffi::c_void;
type FarProc = *const core::ffi::c_void;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryA(name: *const i8) -> HModule;
    fn GetProcAddress(module: HModule, name: *const i8) -> FarProc;
    fn FreeLibrary(module: HModule) -> i32;
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let good_path = CString::new(args[1].as_str()).unwrap();
    let bad_path = CString::new(args[2].as_str()).unwrap();

    unsafe {
        let bad_mod = LoadLibraryA(bad_path.as_ptr());
        assert!(bad_mod.is_null(), "tampered dll must fail LoadLibraryA cleanly");

        let hmod = LoadLibraryA(good_path.as_ptr());
        assert!(!hmod.is_null(), "packed dll LoadLibraryA failed");

        let p_add = GetProcAddress(hmod, b"kiwi_add\0".as_ptr() as *const i8);
        let p_tls = GetProcAddress(hmod, b"kiwi_tls_step\0".as_ptr() as *const i8);
        let p_unw = GetProcAddress(hmod, b"kiwi_unwind_check\0".as_ptr() as *const i8);
        assert!(!p_add.is_null() && !p_tls.is_null() && !p_unw.is_null());

        let f_add: extern "C" fn(u64, u64) -> u64 = core::mem::transmute(p_add);
        let f_tls: extern "C" fn(u64) -> u64 = core::mem::transmute(p_tls);
        let f_unw: extern "C" fn() -> u32 = core::mem::transmute(p_unw);

        let sum = f_add(1337, 42);
        let unw = f_unw();
        let main_tls = f_tls(7);

        let f_tls_addr = p_tls as usize;
        let worker_tls = thread::spawn(move || {
            let f: extern "C" fn(u64) -> u64 = core::mem::transmute(f_tls_addr);
            f(99)
        })
        .join()
        .unwrap();

        let freed = FreeLibrary(hmod);
        assert_ne!(freed, 0);
        println!("dll_ok sum={sum} unw={unw} mtls={main_tls:x} wtls={worker_tls:x}");
    }
}
"#;
    fs::write(&host_src, host_code).expect("write host source");

    let compile_host = Command::new("rustc")
        .args(["-O", "-o"])
        .arg(&host_exe)
        .arg(&host_src)
        .output()
        .expect("compile host loader");
    assert!(
        compile_host.status.success(),
        "rustc host failed: {}",
        String::from_utf8_lossy(&compile_host.stderr)
    );

    let run_host = Command::new(&host_exe)
        .arg(&packed_dll)
        .arg(&tampered_dll)
        .output()
        .expect("run host loader");
    assert!(
        run_host.status.success(),
        "packed dll host failed {:?}: stdout={} stderr={}",
        run_host.status.code(),
        String::from_utf8_lossy(&run_host.stdout),
        String::from_utf8_lossy(&run_host.stderr)
    );
    let out = String::from_utf8_lossy(&run_host.stdout);
    assert!(
        out.contains("dll_ok sum=64599 unw=1 mtls=10002007 wtls=10002063"),
        "unexpected dll host output: {out}"
    );

    let _ = fs::remove_dir_all(&tmp);
}
