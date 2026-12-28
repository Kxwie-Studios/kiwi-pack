use std::time::{SystemTime, UNIX_EPOCH};

use pe_lens::{analyze_bytes, AnalyzeOptions};

use crate::compress::{
    apply_stream_mask, lz4_compress_block, lz4_decompress_block, section_stream_key,
};
use crate::pe::{
    align_up_u32, align_up_usize, compute_pe_checksum, read_u32_le, read_u64_le, write_u16_le,
    write_u32_le, write_u64_le, ParsedPe64, DIR_BASERELOC, DIR_BOUND_IMPORT, DIR_COM_DESCRIPTOR,
    DIR_DEBUG, DIR_DELAY_IMPORT, DIR_EXCEPTION, DIR_EXPORT, DIR_IAT, DIR_IMPORT, DIR_LOAD_CONFIG,
    DIR_RESOURCE, DIR_SECURITY, DIR_TLS, IMAGE_FILE_DLL, IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use crate::stub::build_x64_unpacker_stub;
use crate::{
    blake3_hex, hex_encode, sha256_hex, shannon_entropy, PackInfo, PackOptions, PackReport,
    PackedSectionRecord, SectionStat, UnpackReport, FLAG_ENCRYPTED, FLAG_STATIC_META, PACK_MAGIC,
};

const PACK_HEADER_SIZE: usize = 128;
const SEC_DESC_SIZE: usize = 32;
const STUB_APIS: [&str; 4] = [
    "LoadLibraryA",
    "GetProcAddress",
    "VirtualProtect",
    "ExitProcess",
];

fn derive_stream_key(seed: Option<u64>, orig_blake3: &[u8; 32]) -> u64 {
    if let Some(s) = seed {
        return s | 1;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x517C_C1B7_2722_0A95);
    let mut k = u64::from_le_bytes(orig_blake3[0..8].try_into().unwrap_or([0; 8]));
    k ^= nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    k | 1
}

pub fn pack_pe(input: &[u8], opts: &PackOptions) -> Result<(Vec<u8>, PackReport), String> {
    let parsed = ParsedPe64::parse(input)?;
    if (parsed.characteristics & IMAGE_FILE_DLL) != 0 {
        return Err("DLL packing is not enabled in v1.0; supply a PE32+ executable (.exe)".to_string());
    }
    if parsed.data_dirs[DIR_COM_DESCRIPTOR].rva != 0 {
        return Err(".NET CLR assemblies are not supported by native PE32+ section packing".to_string());
    }
    if parsed.sections.iter().any(|s| s.name == ".kiwip1") {
        return Err("Input PE is already packed with kiwi-pack".to_string());
    }
    if parsed.sections.is_empty() {
        return Err("Input PE has zero sections".to_string());
    }

    let orig_blake3_bytes = *blake3::hash(input).as_bytes();
    let stream_key = if opts.encrypt {
        derive_stream_key(opts.seed, &orig_blake3_bytes)
    } else {
        0
    };
    let flags = FLAG_STATIC_META | if opts.encrypt { FLAG_ENCRYPTED } else { 0 };

    let sec_align = parsed.section_alignment.max(0x1000);
    let file_align = parsed.file_alignment.max(0x200);

    let first_sec_va = parsed
        .sections
        .iter()
        .map(|s| s.virtual_address)
        .min()
        .unwrap_or(0x1000);
    if first_sec_va < 0x1000 {
        return Err(format!("Invalid first section RVA 0x{first_sec_va:x}"));
    }

    let orig_img_end = parsed
        .sections
        .iter()
        .map(|s| {
            let span = s.virtual_size.max(s.raw_size).max(1);
            align_up_u32(s.virtual_address.saturating_add(span), sec_align)
        })
        .max()
        .unwrap_or(sec_align)
        .max(align_up_u32(parsed.size_of_image, sec_align));

    let kiwip0_va = first_sec_va;
    let kiwip0_vsize = orig_img_end.saturating_sub(kiwip0_va);
    let stub_sec_va = align_up_u32(orig_img_end, sec_align);

    let mut sec_stats = Vec::with_capacity(parsed.sections.len());
    let mut comp_blobs: Vec<Vec<u8>> = Vec::with_capacity(parsed.sections.len());

    for (idx, sec) in parsed.sections.iter().enumerate() {
        let raw_start = sec.raw_offset as usize;
        let raw_len = sec.raw_size as usize;
        let slice = if raw_len > 0 && raw_start < input.len() {
            let end = raw_start.saturating_add(raw_len).min(input.len());
            &input[raw_start..end]
        } else {
            &[]
        };

        let mut comp = if slice.is_empty() {
            Vec::new()
        } else {
            lz4_compress_block(slice)
        };
        let orig_ent = shannon_entropy(slice);
        if opts.encrypt && !comp.is_empty() {
            apply_stream_mask(&mut comp, section_stream_key(stream_key, idx as u64));
        }
        let packed_ent = shannon_entropy(&comp);
        let ratio = if slice.is_empty() {
            100.0
        } else {
            ((comp.len() as f64 / slice.len() as f64) * 1000.0).round() / 10.0
        };

        sec_stats.push(SectionStat {
            name: sec.name.clone(),
            virtual_address: sec.virtual_address,
            virtual_size: sec.virtual_size.max(sec.raw_size),
            raw_size: slice.len() as u32,
            compressed_size: comp.len() as u32,
            ratio_pct: ratio,
            win_protect: sec.to_win_protect(),
            orig_entropy: orig_ent,
            packed_entropy: packed_ent,
        });
        comp_blobs.push(comp);
    }

    let orig_hdr_len = (parsed.size_of_headers as usize).min(input.len());
    let mut orig_hdr_comp = lz4_compress_block(&input[..orig_hdr_len]);
    if opts.encrypt {
        apply_stream_mask(&mut orig_hdr_comp, section_stream_key(stream_key, 0xFFFF));
    }

    let sec_table_off = PACK_HEADER_SIZE;
    let sec_table_size = parsed.sections.len() * SEC_DESC_SIZE;
    let imp_dir_off = align_up_usize(sec_table_off + sec_table_size, 8);
    let imp_dir_size = 40usize;
    let ilt_off = imp_dir_off + imp_dir_size;
    let ilt_size = (STUB_APIS.len() + 1) * 8;
    let mut stub_sec = vec![0u8; ilt_off + ilt_size];

    let dll_name_off = stub_sec.len();
    stub_sec.extend_from_slice(b"KERNEL32.dll\0");
    let dll_name_rva = stub_sec_va + dll_name_off as u32;

    let mut ilt_entries = Vec::with_capacity(STUB_APIS.len());
    for api in STUB_APIS {
        if stub_sec.len() % 2 != 0 {
            stub_sec.push(0);
        }
        let ibn_off = stub_sec.len();
        stub_sec.extend_from_slice(&0u16.to_le_bytes());
        stub_sec.extend_from_slice(api.as_bytes());
        stub_sec.push(0);
        ilt_entries.push(u64::from(stub_sec_va + ibn_off as u32));
    }

    for (i, &val) in ilt_entries.iter().enumerate() {
        write_u64_le(&mut stub_sec, ilt_off + i * 8, val);
    }
    write_u64_le(&mut stub_sec, ilt_off + STUB_APIS.len() * 8, 0);

    let dummy_reloc_off = align_up_usize(stub_sec.len(), 4);
    stub_sec.resize(dummy_reloc_off + 12, 0);
    write_u32_le(&mut stub_sec, dummy_reloc_off, stub_sec_va);
    write_u32_le(&mut stub_sec, dummy_reloc_off + 4, 12);
    let dummy_reloc_rva = stub_sec_va + dummy_reloc_off as u32;

    let stub_code_off = align_up_usize(stub_sec.len(), 16);
    stub_sec.resize(stub_code_off, 0x90);
    let stub_entry_rva = stub_sec_va + stub_code_off as u32;
    let stub_code = build_x64_unpacker_stub(stub_sec_va, stub_entry_rva)?;
    let stub_code_size = stub_code.len() as u32;
    stub_sec.extend_from_slice(&stub_code);

    let stub_sec_vsize = stub_sec.len() as u32;
    let stub_sec_raw_size = align_up_usize(stub_sec.len(), file_align as usize);
    stub_sec.resize(stub_sec_raw_size, 0);

    let data_sec_va = align_up_u32(stub_sec_va.saturating_add(stub_sec_vsize.max(1)), sec_align);
    let stub_iat_rva = data_sec_va;
    let stub_iat_size = (STUB_APIS.len() + 1) * 8;
    let mut data_sec = vec![0u8; stub_iat_size];
    for (i, &val) in ilt_entries.iter().enumerate() {
        write_u64_le(&mut data_sec, i * 8, val);
    }
    write_u64_le(&mut data_sec, STUB_APIS.len() * 8, 0);

    write_u32_le(&mut stub_sec, imp_dir_off, stub_sec_va + ilt_off as u32);
    write_u32_le(&mut stub_sec, imp_dir_off + 4, 0);
    write_u32_le(&mut stub_sec, imp_dir_off + 8, 0);
    write_u32_le(&mut stub_sec, imp_dir_off + 12, dll_name_rva);
    write_u32_le(&mut stub_sec, imp_dir_off + 16, stub_iat_rva);

    let orig_hdr_data_off = align_up_usize(data_sec.len(), 8);
    data_sec.resize(orig_hdr_data_off, 0);
    let orig_hdr_rva = data_sec_va + orig_hdr_data_off as u32;
    data_sec.extend_from_slice(&orig_hdr_comp);

    for (idx, (sec, blob)) in parsed.sections.iter().zip(comp_blobs.iter()).enumerate() {
        let comp_off = align_up_usize(data_sec.len(), 8);
        data_sec.resize(comp_off, 0);
        let comp_rva = if blob.is_empty() {
            0
        } else {
            let rva = data_sec_va + comp_off as u32;
            data_sec.extend_from_slice(blob);
            rva
        };

        let d_off = sec_table_off + idx * SEC_DESC_SIZE;
        let unpacked_len = (sec.raw_size as usize).min(input.len().saturating_sub(sec.raw_offset as usize)) as u32;
        write_u32_le(&mut stub_sec, d_off, sec.virtual_address);
        write_u32_le(&mut stub_sec, d_off + 4, unpacked_len);
        write_u32_le(&mut stub_sec, d_off + 8, comp_rva);
        write_u32_le(&mut stub_sec, d_off + 12, blob.len() as u32);
        write_u32_le(&mut stub_sec, d_off + 16, sec.virtual_size.max(sec.raw_size));
        write_u32_le(&mut stub_sec, d_off + 20, sec.to_win_protect());
        write_u32_le(&mut stub_sec, d_off + 24, sec.raw_offset);
        write_u32_le(&mut stub_sec, d_off + 28, sec.raw_size);
    }

    let data_sec_vsize = data_sec.len() as u32;
    let data_sec_raw_size = align_up_usize(data_sec.len(), file_align as usize);
    data_sec.resize(data_sec_raw_size, 0);

    stub_sec[0..8].copy_from_slice(&PACK_MAGIC);
    write_u32_le(&mut stub_sec, 8, flags);
    write_u32_le(&mut stub_sec, 12, parsed.sections.len() as u32);
    write_u32_le(&mut stub_sec, 16, parsed.entry_point_rva);
    write_u32_le(&mut stub_sec, 20, parsed.data_dirs[DIR_IMPORT].rva);
    write_u32_le(&mut stub_sec, 24, parsed.data_dirs[DIR_BASERELOC].rva);
    write_u32_le(&mut stub_sec, 28, parsed.data_dirs[DIR_BASERELOC].size);
    write_u32_le(&mut stub_sec, 32, parsed.data_dirs[DIR_TLS].rva);
    write_u32_le(&mut stub_sec, 36, stub_iat_rva);
    write_u64_le(&mut stub_sec, 40, parsed.image_base);
    write_u64_le(&mut stub_sec, 48, stream_key);
    write_u32_le(&mut stub_sec, 56, stub_sec_va + sec_table_off as u32);
    write_u32_le(&mut stub_sec, 60, orig_hdr_rva);
    write_u32_le(&mut stub_sec, 64, orig_hdr_comp.len() as u32);
    write_u32_le(&mut stub_sec, 68, orig_hdr_len as u32);
    write_u32_le(&mut stub_sec, 72, input.len() as u32);
    write_u32_le(&mut stub_sec, 76, parsed.checksum);
    stub_sec[80..112].copy_from_slice(&orig_blake3_bytes);
    write_u32_le(&mut stub_sec, 112, stub_entry_rva);
    write_u32_le(&mut stub_sec, 116, stub_code_size);

    let out_hdr_size = align_up_usize(parsed.section_table_offset + 3 * 40, file_align as usize);
    let mut out = vec![0u8; out_hdr_size];
    let copy_hdr_len = parsed.section_table_offset.min(input.len()).min(out.len());
    out[..copy_hdr_len].copy_from_slice(&input[..copy_hdr_len]);

    let stub_raw_off = out.len();
    out.extend_from_slice(&stub_sec);
    let data_raw_off = out.len();
    out.extend_from_slice(&data_sec);

    let final_image_size = align_up_u32(data_sec_va.saturating_add(data_sec_vsize.max(1)), sec_align);

    write_u16_le(&mut out, parsed.coff_offset + 2, 3);
    write_u32_le(&mut out, parsed.optional_offset + 4, stub_sec_raw_size as u32);
    write_u32_le(&mut out, parsed.optional_offset + 8, data_sec_raw_size as u32);
    write_u32_le(&mut out, parsed.optional_offset + 12, kiwip0_vsize);
    write_u32_le(&mut out, parsed.optional_offset + 16, stub_entry_rva);
    write_u32_le(&mut out, parsed.optional_offset + 20, stub_sec_va);
    write_u32_le(&mut out, parsed.optional_offset + 56, final_image_size);
    write_u32_le(&mut out, parsed.optional_offset + 60, out_hdr_size as u32);

    let clean_dll_chars = (parsed.dll_characteristics & !0x4000) | 0x0040 | 0x0100;
    write_u16_le(&mut out, parsed.optional_offset + 70, clean_dll_chars);

    let clear_dirs = [
        DIR_EXPORT,
        DIR_RESOURCE,
        DIR_SECURITY,
        DIR_DEBUG,
        DIR_TLS,
        DIR_LOAD_CONFIG,
        DIR_BOUND_IMPORT,
        DIR_DELAY_IMPORT,
        DIR_COM_DESCRIPTOR,
    ];
    for d in clear_dirs {
        let off = parsed.data_dirs_offset + d * 8;
        write_u32_le(&mut out, off, 0);
        write_u32_le(&mut out, off + 4, 0);
    }

    let imp_off = parsed.data_dirs_offset + DIR_IMPORT * 8;
    write_u32_le(&mut out, imp_off, stub_sec_va + imp_dir_off as u32);
    write_u32_le(&mut out, imp_off + 4, imp_dir_size as u32);

    let iat_off = parsed.data_dirs_offset + DIR_IAT * 8;
    write_u32_le(&mut out, iat_off, stub_iat_rva);
    write_u32_le(&mut out, iat_off + 4, stub_iat_size as u32);

    let rel_off = parsed.data_dirs_offset + DIR_BASERELOC * 8;
    write_u32_le(&mut out, rel_off, dummy_reloc_rva);
    write_u32_le(&mut out, rel_off + 4, 12);

    let exc_off = parsed.data_dirs_offset + DIR_EXCEPTION * 8;
    write_u32_le(&mut out, exc_off, parsed.data_dirs[DIR_EXCEPTION].rva);
    write_u32_le(&mut out, exc_off + 4, parsed.data_dirs[DIR_EXCEPTION].size);

    write_section_hdr(
        &mut out,
        parsed.section_table_offset,
        b".kiwip0\0",
        kiwip0_vsize,
        kiwip0_va,
        0,
        0,
        IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
    );
    write_section_hdr(
        &mut out,
        parsed.section_table_offset + 40,
        b".kiwip1\0",
        stub_sec_vsize,
        stub_sec_va,
        stub_sec_raw_size as u32,
        stub_raw_off as u32,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    );
    write_section_hdr(
        &mut out,
        parsed.section_table_offset + 80,
        b".kiwipd\0",
        data_sec_vsize,
        data_sec_va,
        data_sec_raw_size as u32,
        data_raw_off as u32,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
    );

    let checksum = compute_pe_checksum(&out, parsed.checksum_offset);
    write_u32_le(&mut out, parsed.checksum_offset, checksum);

    if !opts.allow_expansion && out.len() >= input.len() {
        return Err(format!(
            "Packed size ({} bytes) did not shrink input ({} bytes); pass --force to write anyway",
            out.len(),
            input.len()
        ));
    }

    let (pe_lens_score, pe_lens_verdict, checksum_valid) =
        match analyze_bytes("packed.exe", &out, &AnalyzeOptions::default()) {
            Ok(rep) => (Some(rep.triage.score), Some(rep.triage.verdict), rep.pe.checksum_valid),
            Err(_) => (None, None, false),
        };

    let ratio_pct = ((out.len() as f64 / input.len().max(1) as f64) * 1000.0).round() / 10.0;
    let report = PackReport {
        original_size: input.len(),
        packed_size: out.len(),
        ratio_pct,
        encrypted: opts.encrypt,
        stream_key,
        original_oep_rva: parsed.entry_point_rva,
        stub_entry_rva,
        stub_code_size,
        original_blake3: hex_encode(&orig_blake3_bytes),
        packed_blake3: blake3_hex(&out),
        packed_sha256: sha256_hex(&out),
        sections: sec_stats,
        pe_lens_score,
        pe_lens_verdict,
        checksum_valid,
    };

    Ok((out, report))
}

#[allow(clippy::too_many_arguments)]
fn write_section_hdr(
    out: &mut [u8],
    off: usize,
    name: &[u8; 8],
    vsize: u32,
    va: u32,
    raw_size: u32,
    raw_off: u32,
    chars: u32,
) {
    out[off..off + 8].copy_from_slice(name);
    write_u32_le(out, off + 8, vsize);
    write_u32_le(out, off + 12, va);
    write_u32_le(out, off + 16, raw_size);
    write_u32_le(out, off + 20, raw_off);
    write_u32_le(out, off + 24, 0);
    write_u32_le(out, off + 28, 0);
    write_u16_le(out, off + 32, 0);
    write_u16_le(out, off + 34, 0);
    write_u32_le(out, off + 36, chars);
}

struct ParsedPackMeta {
    flags: u32,
    section_count: u32,
    orig_oep_rva: u32,
    orig_image_base: u64,
    stream_key: u64,
    orig_hdr_rva: u32,
    orig_hdr_comp_size: u32,
    orig_hdr_raw_size: u32,
    orig_file_size: u32,
    orig_blake3: [u8; 32],
    stub_entry_rva: u32,
    stub_code_size: u32,
    records: Vec<PackedSectionRecord>,
}

fn parse_pack_meta(packed: &[u8]) -> Result<(ParsedPe64, ParsedPackMeta), String> {
    let pe = ParsedPe64::parse(packed)?;
    let stub_sec = pe
        .sections
        .iter()
        .find(|s| s.name == ".kiwip1")
        .ok_or("Not a kiwi-pack binary: missing .kiwip1 section")?;
    let hdr_off = stub_sec.raw_offset as usize;
    if hdr_off + PACK_HEADER_SIZE > packed.len() {
        return Err("Truncated KIWIPK01 header".to_string());
    }
    if packed[hdr_off..hdr_off + 8] != PACK_MAGIC {
        return Err("Invalid KIWIPK01 magic bytes".to_string());
    }

    let flags = read_u32_le(packed, hdr_off + 8)?;
    let section_count = read_u32_le(packed, hdr_off + 12)?;
    let orig_oep_rva = read_u32_le(packed, hdr_off + 16)?;
    let orig_image_base = read_u64_le(packed, hdr_off + 40)?;
    let stream_key = read_u64_le(packed, hdr_off + 48)?;
    let sec_table_rva = read_u32_le(packed, hdr_off + 56)?;
    let orig_hdr_rva = read_u32_le(packed, hdr_off + 60)?;
    let orig_hdr_comp_size = read_u32_le(packed, hdr_off + 64)?;
    let orig_hdr_raw_size = read_u32_le(packed, hdr_off + 68)?;
    let orig_file_size = read_u32_le(packed, hdr_off + 72)?;
    let mut orig_blake3 = [0u8; 32];
    orig_blake3.copy_from_slice(&packed[hdr_off + 80..hdr_off + 112]);
    let stub_entry_rva = read_u32_le(packed, hdr_off + 112)?;
    let stub_code_size = read_u32_le(packed, hdr_off + 116)?;

    let sec_table_off = pe
        .rva_to_offset(sec_table_rva, packed.len())
        .ok_or("Invalid section table RVA in KIWIPK01 header")?;
    if sec_table_off + (section_count as usize) * SEC_DESC_SIZE > packed.len() {
        return Err("Truncated packed section table".to_string());
    }

    let mut records = Vec::with_capacity(section_count as usize);
    for i in 0..(section_count as usize) {
        let d = sec_table_off + i * SEC_DESC_SIZE;
        records.push(PackedSectionRecord {
            dest_rva: read_u32_le(packed, d)?,
            unpacked_size: read_u32_le(packed, d + 4)?,
            comp_rva: read_u32_le(packed, d + 8)?,
            comp_size: read_u32_le(packed, d + 12)?,
            virtual_size: read_u32_le(packed, d + 16)?,
            win_protect: read_u32_le(packed, d + 20)?,
            orig_raw_offset: read_u32_le(packed, d + 24)?,
            orig_raw_size: read_u32_le(packed, d + 28)?,
        });
    }

    Ok((
        pe,
        ParsedPackMeta {
            flags,
            section_count,
            orig_oep_rva,
            orig_image_base,
            stream_key,
            orig_hdr_rva,
            orig_hdr_comp_size,
            orig_hdr_raw_size,
            orig_file_size,
            orig_blake3,
            stub_entry_rva,
            stub_code_size,
            records,
        },
    ))
}

pub fn inspect_packed(packed: &[u8]) -> Result<PackInfo, String> {
    let (_, meta) = parse_pack_meta(packed)?;
    let ratio_pct =
        ((packed.len() as f64 / f64::from(meta.orig_file_size.max(1))) * 1000.0).round() / 10.0;
    Ok(PackInfo {
        magic: String::from_utf8_lossy(&PACK_MAGIC).into_owned(),
        flags: meta.flags,
        encrypted: (meta.flags & FLAG_ENCRYPTED) != 0,
        section_count: meta.section_count,
        orig_oep_rva: meta.orig_oep_rva,
        stub_entry_rva: meta.stub_entry_rva,
        stub_code_size: meta.stub_code_size,
        orig_image_base: meta.orig_image_base,
        orig_file_size: meta.orig_file_size,
        packed_file_size: packed.len(),
        ratio_pct,
        orig_blake3: hex_encode(&meta.orig_blake3),
        sections: meta.records,
    })
}

pub fn unpack_pe(packed: &[u8]) -> Result<(Vec<u8>, UnpackReport), String> {
    let (pe, meta) = parse_pack_meta(packed)?;
    let encrypted = (meta.flags & FLAG_ENCRYPTED) != 0;

    let hdr_data_off = pe
        .rva_to_offset(meta.orig_hdr_rva, packed.len())
        .ok_or("Invalid orig_headers_rva")?;
    let hdr_end = hdr_data_off
        .saturating_add(meta.orig_hdr_comp_size as usize)
        .min(packed.len());
    let mut hdr_comp = packed[hdr_data_off..hdr_end].to_vec();
    if encrypted {
        apply_stream_mask(&mut hdr_comp, section_stream_key(meta.stream_key, 0xFFFF));
    }
    let orig_headers = lz4_decompress_block(&hdr_comp, meta.orig_hdr_raw_size as usize)?;

    let mut restored = vec![0u8; meta.orig_file_size as usize];
    let copy_hdr = orig_headers.len().min(restored.len());
    restored[..copy_hdr].copy_from_slice(&orig_headers[..copy_hdr]);

    for (idx, rec) in meta.records.iter().enumerate() {
        if rec.comp_size == 0 || rec.unpacked_size == 0 {
            continue;
        }
        let off = pe
            .rva_to_offset(rec.comp_rva, packed.len())
            .ok_or_else(|| format!("Invalid section {idx} compressed RVA 0x{:x}", rec.comp_rva))?;
        let end = off.saturating_add(rec.comp_size as usize);
        if end > packed.len() {
            return Err(format!("Truncated compressed blob for section {idx}"));
        }
        let mut comp = packed[off..end].to_vec();
        if encrypted {
            apply_stream_mask(&mut comp, section_stream_key(meta.stream_key, idx as u64));
        }
        let unpacked = lz4_decompress_block(&comp, rec.unpacked_size as usize)?;
        let dst_off = rec.orig_raw_offset as usize;
        if dst_off.saturating_add(unpacked.len()) > restored.len() {
            return Err(format!("Section {idx} exceeds original file size"));
        }
        restored[dst_off..dst_off + unpacked.len()].copy_from_slice(&unpacked);
    }

    let got_blake3 = *blake3::hash(&restored).as_bytes();
    if got_blake3 != meta.orig_blake3 {
        return Err(format!(
            "BLAKE3 integrity check failed: expected {}, got {}",
            hex_encode(&meta.orig_blake3),
            hex_encode(&got_blake3)
        ));
    }

    Ok((
        restored.clone(),
        UnpackReport {
            packed_size: packed.len(),
            restored_size: restored.len(),
            blake3: hex_encode(&got_blake3),
            integrity_verified: true,
        },
    ))
}

pub fn verify_packed(packed: &[u8]) -> Result<UnpackReport, String> {
    let (_, rep) = unpack_pe(packed)?;
    Ok(rep)
}
