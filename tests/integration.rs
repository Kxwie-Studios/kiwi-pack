use std::io::{Read, Write};
use std::net::TcpStream;

use kiwi_pack::batch::batch_pack_dir;
use kiwi_pack::bcj::{
    bcj_x64_decode, bcj_x64_encode, bcj_x64_jcc_decode, bcj_x64_jcc_encode, delta4_decode,
    delta4_encode, delta8_decode, delta8_encode,
};
use kiwi_pack::bench::bench_pe;
use kiwi_pack::compress::{
    apply_arx_cbc_decrypt, apply_arx_cbc_encrypt, apply_arx_stream_mask, apply_stream_mask,
    fnv1a_64_update, lz4_compress_block, lz4_compress_block_with_level, lz4_decompress_block,
    section_stream_key, ArxCbcParams, FNV64_OFFSET,
};
use kiwi_pack::diff::diff_pe_bytes;
use kiwi_pack::html_report::render_pack_report_html;
#[cfg(windows)]
use kiwi_pack::packer::verify_payload_integrity;
use kiwi_pack::packer::{
    disassemble_packed_stub, inspect_packed, pack_pe, unpack_pe, verify_packed,
};
use kiwi_pack::pe::{
    write_u16_le, write_u32_le, write_u64_le, ParsedPe64, DIR_BASERELOC, DIR_RESOURCE,
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,
    IMAGE_FILE_DLL, IMAGE_FILE_RELOCS_STRIPPED,
};
use kiwi_pack::server::start_background_server;
use kiwi_pack::stub::{
    build_x64_unpacker_stub, build_x64_unpacker_stub_ex, StubBuildConfig, StubRegAlloc,
    DESC_SIZE_V2,
};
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
        assert!(resp.contains("max+bcj+delta+arx-cbc"));
        assert!(resp.contains("challenge"));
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
    assert!(stub.len() > 400 && stub.len() < 3072);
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
        ..PackOptions::default()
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
    assert_eq!(bench.entries.len(), 6);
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
            delta: false,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: false,
            ..PackOptions::default()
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
            ..PackOptions::default()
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
            ..PackOptions::default()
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
            ..PackOptions::default()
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
            ..PackOptions::default()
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

#[test]
fn lz4_max_optimal_parse_round_trips_and_beats_hc() {
    let mut structured = Vec::new();
    for i in 0..160u32 {
        structured.extend_from_slice(b"KIWI_TABLE_ENTRY_PREFIX_");
        structured.extend_from_slice(&i.to_le_bytes());
        structured.extend_from_slice(b"_COMMON_BLOCK_HEADER_");
        if i % 3 == 0 {
            structured.extend_from_slice(b"KIWI_TABLE_ENTRY_PREFIX_VARIANT_A_");
        } else {
            structured.extend_from_slice(b"KIWI_TABLE_ENTRY_PREFIX_VARIANT_B_");
        }
        structured.extend((0..16u8).map(|x| x.wrapping_mul((i as u8).wrapping_add(5))));
    }

    let fast = lz4_compress_block_with_level(&structured, CompressionLevel::Fast);
    let hc = lz4_compress_block_with_level(&structured, CompressionLevel::Hc);
    let max = lz4_compress_block_with_level(&structured, CompressionLevel::Max);
    assert_eq!(
        lz4_decompress_block(&max, structured.len()).expect("lz4 max decode"),
        structured
    );
    assert!(
        max.len() <= hc.len() && hc.len() <= fast.len(),
        "Max ({}) <= HC ({}) <= Fast ({})",
        max.len(),
        hc.len(),
        fast.len()
    );

    for tiny in [
        vec![],
        b"a".to_vec(),
        b"short123456".to_vec(),
        vec![0x7Au8; 8192],
    ] {
        let comp = lz4_compress_block_with_level(&tiny, CompressionLevel::Max);
        let decomp = lz4_decompress_block(&comp, tiny.len()).expect("lz4 max edge decode");
        assert_eq!(decomp, tiny);
    }
}

#[test]
fn delta4_and_delta8_filters_are_bijective_and_shrink_tables() {
    let mut pdata_like = Vec::new();
    let mut rva = 0x1000u32;
    for i in 0..512u32 {
        let len = 0x40 + (i % 4) * 0x10;
        pdata_like.extend_from_slice(&rva.to_le_bytes());
        pdata_like.extend_from_slice(&(rva + len).to_le_bytes());
        pdata_like.extend_from_slice(&(0x40000 + i * 16).to_le_bytes());
        rva += len;
    }
    let plain4 = lz4_compress_block_with_level(&pdata_like, CompressionLevel::Hc).len();
    let mut d4 = pdata_like.clone();
    delta4_encode(&mut d4);
    let comp4 = lz4_compress_block_with_level(&d4, CompressionLevel::Hc).len();
    delta4_decode(&mut d4);
    assert_eq!(d4, pdata_like);
    assert!(comp4 < plain4, "Delta4 ({comp4}) < plain ({plain4})");

    let mut ptr_table = Vec::new();
    let mut va = 0x0000_0001_4008_0000u64;
    for i in 0..512u64 {
        ptr_table.extend_from_slice(&va.to_le_bytes());
        va = va.wrapping_add(0x20 + (i & 3) * 8);
    }
    let plain8 = lz4_compress_block_with_level(&ptr_table, CompressionLevel::Hc).len();
    let mut d8 = ptr_table.clone();
    delta8_encode(&mut d8);
    let comp8 = lz4_compress_block_with_level(&d8, CompressionLevel::Hc).len();
    delta8_decode(&mut d8);
    assert_eq!(d8, ptr_table);
    assert!(comp8 < plain8, "Delta8 ({comp8}) < plain ({plain8})");

    for len in [0usize, 1, 3, 4, 7, 8, 9, 15, 16, 17, 63] {
        let orig: Vec<u8> = (0..len)
            .map(|i| (i.wrapping_mul(73) ^ 0x5A) as u8)
            .collect();
        let mut b4 = orig.clone();
        delta4_encode(&mut b4);
        delta4_decode(&mut b4);
        assert_eq!(b4, orig);
        let mut b8 = orig.clone();
        delta8_encode(&mut b8);
        delta8_decode(&mut b8);
        assert_eq!(b8, orig);
    }
}

#[test]
fn arx_cbc_params_unique_and_ciphertext_feedback_avalanches() {
    let p1 = ArxCbcParams::from_seed(2026);
    let p2 = ArxCbcParams::from_seed(2027);
    assert_ne!(p1, p2);
    assert_eq!(p1.weyl & 1, 1);
    assert_eq!(p1.mul1 & 1, 1);
    assert_eq!(p1.mul2 & 1, 1);
    assert_eq!(p1.fb_mul & 1, 1);

    let orig: Vec<u8> = (0..512usize)
        .map(|i| (i.wrapping_mul(29) & 0xFF) as u8)
        .collect();
    let mut enc = orig.clone();
    apply_arx_cbc_encrypt(&mut enc, 0x1234_5678, p1);
    assert_ne!(enc, orig);

    let mut dec = enc.clone();
    apply_arx_cbc_decrypt(&mut dec, 0x1234_5678, p1);
    assert_eq!(dec, orig);

    let mut tampered = enc.clone();
    tampered[10] ^= 0x01;
    apply_arx_cbc_decrypt(&mut tampered, 0x1234_5678, p1);
    assert_eq!(&tampered[..10], &orig[..10]);
    let diff_tail = tampered[11..]
        .iter()
        .zip(orig[11..].iter())
        .filter(|(a, b)| a != b)
        .count();
    assert!(
        diff_tail > 400,
        "1-bit CBC tamper must avalanche across remaining bytes (got {diff_tail}/501)"
    );
}

#[test]
fn stub_reg_alloc_and_seed_permutation_produce_distinct_valid_stubs() {
    let a1 = StubRegAlloc::from_seed(2026);
    let a2 = StubRegAlloc::from_seed(2027);
    assert_ne!(a1, a2);

    let stolen = [0x48u8, 0x83, 0xEC, 0x28];
    let (code1, off1) = build_x64_unpacker_stub_ex(&StubBuildConfig {
        stub_section_rva: 0x8000,
        stub_entry_rva: 0x8200,
        orig_oep_rva: 0x1000,
        desc_size: DESC_SIZE_V2,
        verify_header: true,
        arx_cbc_params: Some(ArxCbcParams::from_seed(2026)),
        alloc: a1,
        stolen_oep_bytes: &stolen,
        stolen_rip_fixups: &[],
    })
    .expect("stub 2026 build");
    let (code2, off2) = build_x64_unpacker_stub_ex(&StubBuildConfig {
        stub_section_rva: 0x8000,
        stub_entry_rva: 0x8200,
        orig_oep_rva: 0x1000,
        desc_size: DESC_SIZE_V2,
        verify_header: true,
        arx_cbc_params: Some(ArxCbcParams::from_seed(2027)),
        alloc: a2,
        stolen_oep_bytes: &stolen,
        stolen_rip_fixups: &[],
    })
    .expect("stub 2027 build");

    assert_ne!(code1, code2);
    let o1 = off1.expect("stolen offset present") as usize;
    let o2 = off2.expect("stolen offset present") as usize;
    assert_eq!(&code1[o1..o1 + 4], &stolen);
    assert_eq!(&code2[o2..o2 + 4], &stolen);

    let insns = pe_lens::disasm::disassemble_entry(&code1, 0x8200, 0x1_4000_0000, true, 1024);
    assert!(insns.iter().any(|i| i.mnemonic == "ror"));
    assert!(insns.iter().any(|i| i.mnemonic == "jmp"));
}

#[test]
fn batch_directory_pack_and_cli_batch_command() {
    use std::fs;
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("kiwi_pack_batch_{}", std::process::id()));
    let in_dir = tmp.join("in");
    let out_dir = tmp.join("out");
    let out_dir_cli = tmp.join("out_cli");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&in_dir).expect("create in dir");

    let exe = build_synthetic_pe64();
    let mut dll = build_synthetic_pe64();
    write_u16_le(&mut dll, 0x84 + 18, 0x0022 | IMAGE_FILE_DLL);
    write_u32_le(&mut dll, 0x98 + 16, 0);
    fs::write(in_dir.join("alpha.exe"), &exe).expect("write exe");
    fs::write(in_dir.join("beta.dll"), &dll).expect("write dll");

    let rep = batch_pack_dir(&in_dir, &out_dir, "max+bcj+delta+arx-cbc", Some(99), false)
        .expect("batch pack");
    assert_eq!(rep.total_files, 2);
    assert_eq!(rep.packed_files, 2);
    assert_eq!(rep.failed_files, 0);
    assert!(rep.items.iter().all(|i| i.verified && i.status == "ok"));

    let restored_exe = unpack_pe(&fs::read(out_dir.join("alpha.exe")).unwrap())
        .expect("unpack batch exe")
        .0;
    assert_eq!(restored_exe, exe);

    let bin = env!("CARGO_BIN_EXE_kiwi-pack");
    let cli = Command::new(bin)
        .args(["batch"])
        .arg(&in_dir)
        .args(["--out-dir"])
        .arg(&out_dir_cli)
        .args(["--preset", "challenge", "--json"])
        .output()
        .expect("run batch cli");
    assert!(
        cli.status.success(),
        "{}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let stdout = String::from_utf8_lossy(&cli.stdout);
    assert!(stdout.contains("\"packed_files\": 2"));
    assert!(unpack_pe(&fs::read(out_dir_cli.join("alpha.exe")).unwrap()).is_err());

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(windows)]
#[test]
fn live_windows_v2_max_delta_arx_cbc_chain_tls_callback_and_challenge_mode() {
    use std::fs;
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("kiwi_pack_v2_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    let src_path = tmp.join("v2_target.rs");
    let orig_exe = tmp.join("v2_target.exe");
    let packed_v2 = tmp.join("v2_lossless.exe");
    let packed_chal_1 = tmp.join("v2_challenge_2026.exe");
    let packed_chal_2 = tmp.join("v2_challenge_2027.exe");
    let packed_tamper_sec = tmp.join("v2_tamper_sec.exe");
    let packed_tamper_hdr = tmp.join("v2_tamper_hdr.exe");

    let sample_code = r#"
use std::cell::Cell;
use std::panic;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

static TLS_CB_RAN: AtomicBool = AtomicBool::new(false);
static DROPS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static TLS_SLOT: Cell<u64> = const { Cell::new(0x2026_0001) };
}

#[link_section = ".CRT$XLB"]
#[used]
static TLS_CALLBACK: unsafe extern "system" fn(
    *mut core::ffi::c_void,
    u32,
    *mut core::ffi::c_void,
) = on_tls_callback;

unsafe extern "system" fn on_tls_callback(
    _hmodule: *mut core::ffi::c_void,
    reason: u32,
    _reserved: *mut core::ffi::c_void,
) {
    if reason == 1 {
        TLS_CB_RAN.store(true, Ordering::SeqCst);
    }
}

static MONO_U32_TABLE: [u32; 1024] = {
    let mut arr = [0u32; 1024];
    let mut i = 0;
    while i < 1024 {
        arr[i] = 0x10000 + (i as u32) * 0x40;
        i += 1;
    }
    arr
};

struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

fn unwind_test(depth: u32) -> u32 {
    let _g = Guard;
    if depth == 0 {
        panic!("v2_unwind");
    }
    unwind_test(depth - 1)
}

fn main() {
    let cb = TLS_CB_RAN.load(Ordering::SeqCst);
    let table_sum: u64 = MONO_U32_TABLE.iter().map(|&v| u64::from(v)).sum();
    let unw = panic::catch_unwind(|| unwind_test(2)).is_err();
    let drops = DROPS.load(Ordering::SeqCst);

    let mut acc = 0u64;
    let mut handles = Vec::new();
    for i in 0u64..4 {
        handles.push(thread::spawn(move || {
            TLS_SLOT.with(|c| {
                let v = c.get().wrapping_add(i * 17);
                c.set(v);
                v
            })
        }));
    }
    for h in handles {
        acc ^= h.join().unwrap();
    }

    let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let ov = exe.ends_with(b"KIWI_V2_OVERLAY_TAG");
    println!("v2_ok tls_cb={cb} sum={table_sum} unw={unw}:{drops} thr={acc:016x} ov={ov}");
}
"#;
    fs::write(&src_path, sample_code).expect("write v2 sample");

    let compile = Command::new("rustc")
        .args(["-O", "-o"])
        .arg(&orig_exe)
        .arg(&src_path)
        .output()
        .expect("compile v2 sample");
    assert!(
        compile.status.success(),
        "rustc v2 sample failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let mut orig_bytes = fs::read(&orig_exe).expect("read v2 exe");
    orig_bytes.extend_from_slice(b"KIWI_V2_OVERLAY_TAG");
    fs::write(&orig_exe, &orig_bytes).expect("write overlay");

    let base_run = Command::new(&orig_exe).output().expect("run orig v2 exe");
    assert!(base_run.status.success());
    let expected = String::from_utf8_lossy(&base_run.stdout).into_owned();
    assert!(expected.contains("tls_cb=true"), "base stdout: {expected}");
    assert!(expected.contains("unw=true:3"), "base stdout: {expected}");
    assert!(expected.contains("ov=true"), "base stdout: {expected}");

    let (v2_bytes, v2_rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: true,
            cipher: StreamCipher::ArxCbc,
            seed: Some(0x2026_AA55),
            allow_expansion: false,
            level: CompressionLevel::Max,
            bcj: true,
            delta: true,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: true,
            chain_keys: true,
            strip_meta: false,
            stolen_oep: false,
            verify_sections: true,
        },
    )
    .expect("pack v2 lossless");
    assert_eq!(v2_rep.magic, "KIWIPK02");
    assert_eq!(v2_rep.cipher, Some(StreamCipher::ArxCbc));
    assert!(v2_rep.chain_keys);
    assert!(v2_rep.verify_sections);
    assert!(
        v2_rep.delta_enabled,
        "Delta4/8 should activate on .pdata/.rdata"
    );
    assert!(v2_rep.tls_callbacks_count >= 1);
    assert!(v2_rep.checksum_valid);
    fs::write(&packed_v2, &v2_bytes).expect("write packed v2");

    let v2_run = Command::new(&packed_v2).output().expect("run packed v2");
    assert!(
        v2_run.status.success(),
        "v2 packed failed {:?}: {}",
        v2_run.status.code(),
        String::from_utf8_lossy(&v2_run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&v2_run.stdout), expected);

    let (restored, unp) = unpack_pe(&v2_bytes).expect("lossless v2 unpack");
    assert!(unp.integrity_verified);
    assert_eq!(restored, orig_bytes);

    let (chal1_bytes, chal1_rep) = pack_pe(&orig_bytes, &PackOptions::challenge_mode(Some(2026)))
        .expect("pack challenge 2026");
    let (chal2_bytes, chal2_rep) = pack_pe(&orig_bytes, &PackOptions::challenge_mode(Some(2027)))
        .expect("pack challenge 2027");
    assert_eq!(chal1_rep.magic, "KIWIPK02");
    assert!(chal1_rep.strip_meta);
    assert!(chal1_rep.chain_keys);
    assert!(chal1_rep.verify_sections);
    assert!(chal1_rep.wipe_packed);
    assert_eq!(chal1_rep.cipher, Some(StreamCipher::ArxCbc));
    assert!(
        chal1_rep.stolen_oep_len > 0,
        "real x64 EXE must steal OEP prologue"
    );
    assert!(!chal1_rep.stolen_oep_disasm.is_empty());
    assert!(chal1_rep.checksum_valid);
    assert_ne!(
        chal1_rep.stub_code_size, 0,
        "challenge stub must be populated"
    );
    assert_ne!(
        chal1_bytes, chal2_bytes,
        "different seeds must permute output"
    );

    let lens = pe_lens::analyze_bytes(
        "challenge.exe",
        &chal1_bytes,
        &pe_lens::AnalyzeOptions::default(),
    )
    .expect("pe-lens analyze challenge");
    assert!(lens.pe.checksum_valid);
    assert!(lens.triage.signatures.iter().any(|s| s.name == "Kiwi Pack"));
    assert!(lens.pe.sections.iter().any(|s| s.name == ".kiwip1"));
    assert!(lens.pe.sections.iter().any(|s| s.name == ".kiwipd"));

    let unpack_err =
        unpack_pe(&chal1_bytes).expect_err("stripped binary must refuse static unpack");
    assert!(unpack_err.contains("stripped"));
    let pv = verify_payload_integrity(&chal1_bytes).expect("payload verify challenge");
    assert!(pv.integrity_verified);
    assert!(!pv.static_meta_present);
    assert!(pv.header_fnv64_verified);
    assert!(pv.per_section_fnv64_verified);

    fs::write(&packed_chal_1, &chal1_bytes).expect("write chal 1");
    fs::write(&packed_chal_2, &chal2_bytes).expect("write chal 2");
    for p in [&packed_chal_1, &packed_chal_2] {
        let run = Command::new(p).output().expect("run challenge exe");
        assert!(
            run.status.success(),
            "challenge {} failed {:?}: {}",
            p.display(),
            run.status.code(),
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&run.stdout), expected);
    }

    let info_c = inspect_packed(&chal1_bytes).expect("inspect challenge");
    assert!(!info_c.static_meta_present);
    assert_eq!(info_c.stolen_oep_len, chal1_rep.stolen_oep_len);
    assert_eq!(chal2_rep.stub_seed, 2027);
    assert_ne!(info_c.flags & kiwi_pack::FLAG_HASH_OEP, 0);
    assert_ne!(info_c.flags & kiwi_pack::FLAG_POST_XFORM, 0);

    let pe_chal = ParsedPe64::parse(&chal1_bytes).expect("parse chal1 for hardening check");
    let stub_sec_c = pe_chal
        .sections
        .iter()
        .find(|s| s.name == ".kiwip1")
        .unwrap();
    let raw_hdr_oep = u32::from_le_bytes(
        chal1_bytes[stub_sec_c.raw_offset as usize + 16..stub_sec_c.raw_offset as usize + 20]
            .try_into()
            .unwrap(),
    );
    assert_ne!(
        raw_hdr_oep, info_c.orig_oep_rva,
        "challenge mode must mask HDR_ORIG_OEP with live FNV64"
    );
    let stub_off_c = pe_chal
        .rva_to_offset(info_c.stub_entry_rva, chal1_bytes.len())
        .unwrap();
    let stub_slice_c = &chal1_bytes[stub_off_c..stub_off_c + info_c.stub_code_size as usize];
    let cp_c = ArxCbcParams::from_seed(chal1_rep.stream_key);
    for secret_param in [cp_c.weyl, cp_c.mul1, cp_c.mul2, cp_c.fb_mul] {
        assert!(
            !stub_slice_c
                .windows(8)
                .any(|w| w == secret_param.to_le_bytes()),
            "arx-cbc param 0x{secret_param:016x} must not appear as plaintext imm64 in stub"
        );
    }

    let mut tamper_sec = chal1_bytes.clone();
    let pe_c = ParsedPe64::parse(&tamper_sec).expect("parse chal1");
    let first_comp = info_c
        .sections
        .iter()
        .find(|s| s.comp_size > 8)
        .expect("non-empty section");
    let sec_off = pe_c
        .rva_to_offset(first_comp.comp_rva, tamper_sec.len())
        .expect("comp offset");
    tamper_sec[sec_off + 4] ^= 0x01;
    assert!(verify_payload_integrity(&tamper_sec).is_err());
    fs::write(&packed_tamper_sec, &tamper_sec).expect("write tamper sec");
    let run_tsec = Command::new(&packed_tamper_sec)
        .output()
        .expect("run tampered section");
    assert!(
        !run_tsec.status.success(),
        "tampered chained section must abort cleanly"
    );

    let mut tamper_hdr = chal1_bytes.clone();
    let stub_sec = pe_c.sections.iter().find(|s| s.name == ".kiwip1").unwrap();
    tamper_hdr[stub_sec.raw_offset as usize + 16] ^= 0x01;
    assert!(verify_payload_integrity(&tamper_hdr).is_err());
    fs::write(&packed_tamper_hdr, &tamper_hdr).expect("write tamper hdr");
    let run_thdr = Command::new(&packed_tamper_hdr)
        .output()
        .expect("run tampered header");
    assert!(!run_thdr.status.success());
    assert_eq!(run_thdr.status.code(), Some(-1073741790));

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(windows)]
#[test]
fn live_windows_v2_dll_max_arx_cbc_chain_and_stolen_oep() {
    use std::fs;
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("kiwi_pack_v2_dll_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    let dll_src = tmp.join("v2_lib.rs");
    let orig_dll = tmp.join("v2_lib.dll");
    let packed_dll = tmp.join("v2_lib.packed.dll");
    let host_src = tmp.join("v2_host.rs");
    let host_exe = tmp.join("v2_host.exe");

    let dll_code = r#"
use std::cell::Cell;

thread_local! {
    static V2_TLS: Cell<u64> = const { Cell::new(0x55AA_0000) };
}

static TABLE: [u64; 256] = {
    let mut t = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = 0x1_4000_0000 + (i as u64) * 0x20;
        i += 1;
    }
    t
};

#[no_mangle]
pub extern "C" fn v2_eval(idx: usize) -> u64 {
    let base = TABLE[idx & 255];
    V2_TLS.with(|c| {
        let next = c.get().wrapping_add(base & 0xFFFF);
        c.set(next);
        next
    })
}
"#;
    fs::write(&dll_src, dll_code).expect("write v2 dll");

    let comp = Command::new("rustc")
        .args(["--crate-type", "cdylib", "-O", "-o"])
        .arg(&orig_dll)
        .arg(&dll_src)
        .output()
        .expect("compile v2 dll");
    assert!(
        comp.status.success(),
        "{}",
        String::from_utf8_lossy(&comp.stderr)
    );

    let orig_bytes = fs::read(&orig_dll).expect("read v2 dll");
    let (packed_bytes, rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: true,
            cipher: StreamCipher::ArxCbc,
            seed: Some(7777),
            allow_expansion: false,
            level: CompressionLevel::Max,
            bcj: true,
            delta: true,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: true,
            chain_keys: true,
            strip_meta: false,
            stolen_oep: true,
            verify_sections: true,
        },
    )
    .expect("pack v2 dll");
    assert_eq!(rep.magic, "KIWIPK02");
    assert!(rep.is_dll);
    assert!(rep.chain_keys);
    assert!(rep.verify_sections);
    assert!(rep.stolen_oep_len > 0);
    let (restored, unp) = unpack_pe(&packed_bytes).expect("lossless v2 dll unpack");
    assert!(unp.integrity_verified);
    assert_eq!(restored, orig_bytes);

    fs::write(&packed_dll, &packed_bytes).expect("write packed v2 dll");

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
    let path = CString::new(args[1].as_str()).unwrap();
    unsafe {
        let h = LoadLibraryA(path.as_ptr());
        assert!(!h.is_null(), "v2 packed dll LoadLibraryA failed");
        let p = GetProcAddress(h, b"v2_eval\0".as_ptr() as *const i8);
        assert!(!p.is_null());
        let f: extern "C" fn(usize) -> u64 = core::mem::transmute(p);
        let a = f(3);
        let addr = p as usize;
        let b = thread::spawn(move || {
            let g: extern "C" fn(usize) -> u64 = core::mem::transmute(addr);
            g(5)
        })
        .join()
        .unwrap();
        assert_ne!(FreeLibrary(h), 0);
        println!("v2_dll_ok a={a:x} b={b:x}");
    }
}
"#;
    fs::write(&host_src, host_code).expect("write v2 host");
    let ch = Command::new("rustc")
        .args(["-O", "-o"])
        .arg(&host_exe)
        .arg(&host_src)
        .output()
        .expect("compile v2 host");
    assert!(
        ch.status.success(),
        "{}",
        String::from_utf8_lossy(&ch.stderr)
    );

    let run = Command::new(&host_exe)
        .arg(&packed_dll)
        .output()
        .expect("run v2 dll host");
    assert!(
        run.status.success(),
        "v2 dll host failed {:?}: stdout={} stderr={}",
        run.status.code(),
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let out = String::from_utf8_lossy(&run.stdout);
    assert!(
        out.contains("v2_dll_ok a=55aa0060 b=55aa00a0"),
        "got: {out}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v21_bcj_rip_bijective_and_relocated_stolen_oep() {
    use kiwi_pack::bcj::{bcj_x64_rip_decode, bcj_x64_rip_encode};

    let mut buf = Vec::with_capacity(512);
    for i in 0..32u32 {
        let target_iat = 0x2000i32;
        let cur = buf.len() as i32;
        buf.extend_from_slice(&[0xFF, 0x15]);
        buf.extend_from_slice(&(target_iat - (cur + 6)).to_le_bytes());

        let cur2 = buf.len() as i32;
        buf.extend_from_slice(&[0x48, 0x8D, 0x0D]);
        buf.extend_from_slice(&(0x3000i32 - (cur2 + 7)).to_le_bytes());

        let cur3 = buf.len() as i32;
        buf.push(0xE8);
        buf.extend_from_slice(&(0x1800i32 - (cur3 + 5)).to_le_bytes());

        buf.push((i.wrapping_mul(37) ^ 0xA5) as u8);
    }
    let orig = buf.clone();
    bcj_x64_rip_encode(&mut buf);
    assert_ne!(buf, orig);
    bcj_x64_rip_decode(&mut buf);
    assert_eq!(buf, orig);

    let mut rand_buf = vec![0u8; 4096];
    let mut s = 0x9E37_79B9_7F4A_7C15u64;
    for b in &mut rand_buf {
        s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        *b = (s >> 56) as u8;
    }
    let rand_orig = rand_buf.clone();
    bcj_x64_rip_encode(&mut rand_buf);
    bcj_x64_rip_decode(&mut rand_buf);
    assert_eq!(rand_buf, rand_orig);

    let mut synth = build_synthetic_pe64();
    let text_raw = 0x400usize;
    let helper_rva = 0x1200u32;
    let oep_rva = 0x1000u32;
    let mut prologue = Vec::new();
    prologue.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
    prologue.push(0xE8);
    let call_disp = (helper_rva as i32) - ((oep_rva + 4 + 5) as i32);
    prologue.extend_from_slice(&call_disp.to_le_bytes());
    prologue.extend_from_slice(&[0x48, 0x8D, 0x05]);
    let lea_disp = (0x2000i32) - ((oep_rva + 9 + 7) as i32);
    prologue.extend_from_slice(&lea_disp.to_le_bytes());
    prologue.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    synth[text_raw..text_raw + prologue.len()].copy_from_slice(&prologue);
    synth[text_raw + 0x200] = 0xC3;

    let (packed, rep) = pack_pe(&synth, &PackOptions::challenge_mode(Some(2121)))
        .expect("pack synthetic PE with RIP-relative stolen OEP");
    assert!(
        rep.stolen_oep_relocated_fixups >= 2,
        "expected call rel32 + lea [rip+disp32] fixups, got {}",
        rep.stolen_oep_relocated_fixups
    );
    assert!(rep.stolen_oep_len >= 16);
    let pv = verify_payload_integrity(&packed).expect("verify payload");
    assert!(pv.integrity_verified);
}
