use kiwi_pack::compress::{
    apply_stream_mask, lz4_compress_block, lz4_decompress_block, section_stream_key,
};
use kiwi_pack::packer::{inspect_packed, pack_pe, unpack_pe, verify_packed};
use kiwi_pack::pe::{write_u16_le, write_u32_le, write_u64_le};
use kiwi_pack::stub::build_x64_unpacker_stub;
use kiwi_pack::PackOptions;

#[test]
fn lz4_and_stream_cipher_round_trip() {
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
            for chunk in 0..40u8 {
                mixed.extend_from_slice(b"KIWI_PACK_REPEAT_HEADER_BLOCK_");
                mixed.push(chunk);
                mixed.extend((0..64u8).map(|x| x.wrapping_mul(chunk.wrapping_add(3))));
            }
            mixed
        },
    ];

    for (idx, data) in cases.iter().enumerate() {
        let mut comp = lz4_compress_block(data);
        let decomp = lz4_decompress_block(&comp, data.len()).expect("lz4 decode should match");
        assert_eq!(&decomp, data, "lz4 mismatch on case {idx}");

        let key = section_stream_key(0xCAFE_BABE_1234_5678, idx as u64);
        apply_stream_mask(&mut comp, key);
        apply_stream_mask(&mut comp, key);
        let decomp2 = lz4_decompress_block(&comp, data.len()).expect("post-xor decode should match");
        assert_eq!(&decomp2, data, "xor round-trip mismatch on case {idx}");
    }
}

#[test]
fn stub_machine_code_disassembles_cleanly() {
    let stub = build_x64_unpacker_stub(0x8000, 0x8200).expect("stub assembly should succeed");
    assert!(stub.len() > 200 && stub.len() < 1024);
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
fn synthetic_pe_pack_inspect_unpack_and_tamper_reject() {
    let orig = build_synthetic_pe64();
    let opts = PackOptions {
        encrypt: true,
        seed: Some(0x1337_C0DE),
        allow_expansion: true,
    };

    let (mut packed, rep) = pack_pe(&orig, &opts).expect("pack should succeed");
    assert!(rep.encrypted);
    assert!(rep.checksum_valid);
    assert_eq!(rep.original_oep_rva, 0x1000);

    let info = inspect_packed(&packed).expect("inspect should parse KIWIPK01");
    assert_eq!(info.magic, "KIWIPK01");
    assert_eq!(info.section_count, 2);
    assert!(info.encrypted);

    let (restored, unp) = unpack_pe(&packed).expect("static unpack should succeed");
    assert!(unp.integrity_verified);
    assert_eq!(restored, orig);

    let pe = kiwi_pack::pe::ParsedPe64::parse(&packed).expect("parse packed");
    let data_off = pe
        .rva_to_offset(info.sections[0].comp_rva, packed.len())
        .expect("comp_rva offset");
    packed[data_off] ^= 0x55;
    assert!(verify_packed(&packed).is_err());
}

#[cfg(windows)]
#[test]
fn live_windows_pack_execute_and_lossless_unpack_real_exe() {
    use std::fs;
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("kiwi_pack_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");

    let src_path = tmp.join("sample_target.rs");
    let orig_exe = tmp.join("sample_target.exe");
    let packed_lz4 = tmp.join("sample_lz4.exe");
    let packed_enc = tmp.join("sample_enc.exe");

    let sample_code = r#"
use std::collections::BTreeMap;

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

fn main() {
    let mut map = BTreeMap::new();
    for i in 0u32..32 {
        map.insert(format!("k{i:02}"), i.wrapping_mul(0x9E37_79B9) ^ 0x5A5A_1234);
    }
    let joined: String = map.iter().map(|(k, v)| format!("{k}={v:08x};")).collect();
    let digest = crc32(joined.as_bytes());
    let secret = "KIWI_PACK_RUNTIME_CANARY_8842";
    println!("canary={secret} crc={digest:08x} count={}", map.len());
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

    let base_run = Command::new(&orig_exe).output().expect("run original exe");
    assert!(base_run.status.success());
    let expected_stdout = String::from_utf8_lossy(&base_run.stdout).into_owned();
    assert!(expected_stdout.contains("KIWI_PACK_RUNTIME_CANARY_8842"));

    let orig_bytes = fs::read(&orig_exe).expect("read original exe");

    let (lz4_bytes, lz4_rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: false,
            seed: None,
            allow_expansion: false,
        },
    )
    .expect("lz4 pack should shrink real rust binary");
    assert!(lz4_rep.packed_size < lz4_rep.original_size);
    assert!(lz4_rep.checksum_valid);
    fs::write(&packed_lz4, &lz4_bytes).expect("write packed lz4");

    let lz4_run = Command::new(&packed_lz4).output().expect("execute lz4 packed exe");
    assert!(
        lz4_run.status.success(),
        "lz4 packed exe failed with {:?}: {}",
        lz4_run.status.code(),
        String::from_utf8_lossy(&lz4_run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&lz4_run.stdout), expected_stdout);

    let (enc_bytes, enc_rep) = pack_pe(
        &orig_bytes,
        &PackOptions {
            encrypt: true,
            seed: Some(0x2026_0419),
            allow_expansion: false,
        },
    )
    .expect("encrypted pack should shrink real rust binary");
    assert!(enc_rep.packed_size < enc_rep.original_size);
    assert!(
        !enc_bytes
            .windows(b"KIWI_PACK_RUNTIME_CANARY_8842".len())
            .any(|w| w == b"KIWI_PACK_RUNTIME_CANARY_8842"),
        "plaintext canary must not appear on disk inside encrypted packed binary"
    );
    fs::write(&packed_enc, &enc_bytes).expect("write packed enc");

    let enc_run = Command::new(&packed_enc).output().expect("execute encrypted packed exe");
    assert!(
        enc_run.status.success(),
        "encrypted packed exe failed with {:?}: {}",
        enc_run.status.code(),
        String::from_utf8_lossy(&enc_run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&enc_run.stdout), expected_stdout);

    let (restored, unp) = unpack_pe(&enc_bytes).expect("static unpack should succeed");
    assert!(unp.integrity_verified);
    assert_eq!(restored, orig_bytes);

    let _ = fs::remove_dir_all(&tmp);
}
