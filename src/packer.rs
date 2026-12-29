use std::time::{SystemTime, UNIX_EPOCH};

use pe_lens::{analyze_bytes, AnalyzeOptions};

use crate::compress::{
    apply_cipher_mask, bcj_x64_decode, bcj_x64_encode, bcj_x64_jcc_decode, bcj_x64_jcc_encode,
    fnv1a_64_update, lz4_compress_block_with_level, lz4_decompress_block, section_stream_key,
    FNV64_OFFSET,
};
use crate::pe::{
    align_up_u32, align_up_usize, compute_pe_checksum, read_u32_le, read_u64_le, write_u16_le,
    write_u32_le, write_u64_le, ParsedPe64, DIR_BASERELOC, DIR_BOUND_IMPORT, DIR_COM_DESCRIPTOR,
    DIR_DEBUG, DIR_DELAY_IMPORT, DIR_EXCEPTION, DIR_EXPORT, DIR_IAT, DIR_IMPORT, DIR_LOAD_CONFIG,
    DIR_RESOURCE, DIR_SECURITY, DIR_TLS, IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,
    IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY, IMAGE_DLLCHARACTERISTICS_GUARD_CF,
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT, IMAGE_FILE_DLL, IMAGE_FILE_RELOCS_STRIPPED,
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use crate::resources::build_preserved_rsrc_section;
use crate::stub::build_x64_unpacker_stub;
use crate::{
    blake3_hex, hex_encode, sha256_hex, shannon_entropy, CompressionLevel, OutputSectionLayout,
    PackInfo, PackOptions, PackReport, PackedSectionRecord, SectionStat, StreamCipher,
    UnpackReport, FLAG_ARX_STREAM, FLAG_BCJ_JCC, FLAG_BCJ_X64, FLAG_ENCRYPTED, FLAG_HAS_EXT_META,
    FLAG_IS_DLL, FLAG_KEEP_RESOURCES, FLAG_LZ4_HC, FLAG_OVERLAY_APPENDED, FLAG_RUNTIME_HASH,
    FLAG_STATIC_META, FLAG_WIPE_PACKED, PACK_MAGIC, SEC_FLAG_BCJ, SEC_FLAG_BCJ_JCC,
    SEC_FLAG_STORED, SEC_PROT_MASK,
};

const PACK_HEADER_SIZE: usize = 160;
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

struct StaticTlsTemplate {
    raw_bytes: Vec<u8>,
    size_of_zero_fill: u32,
    characteristics: u32,
}

fn extract_static_tls_template(pe: &ParsedPe64, input: &[u8]) -> Option<StaticTlsTemplate> {
    let dir = pe.data_dirs[DIR_TLS];
    if dir.rva == 0 || dir.size < 40 {
        return None;
    }
    let off = pe.rva_to_offset(dir.rva, input.len())?;
    if off + 40 > input.len() {
        return None;
    }
    let start_va = read_u64_le(input, off).ok()?;
    let end_va = read_u64_le(input, off + 8).ok()?;
    let idx_va = read_u64_le(input, off + 16).ok()?;
    let size_of_zero_fill = read_u32_le(input, off + 32).ok()?;
    let characteristics = read_u32_le(input, off + 36).ok()?;
    if idx_va == 0 {
        return None;
    }
    if start_va == 0 || end_va < start_va || start_va < pe.image_base {
        return None;
    }
    let tmpl_len = (end_va - start_va) as usize;
    if tmpl_len > 4 * 1024 * 1024 {
        return None;
    }
    let mut raw_bytes = vec![0u8; tmpl_len];
    if tmpl_len > 0 {
        let start_rva = (start_va - pe.image_base) as u32;
        if let Some(src_off) = pe.rva_to_offset(start_rva, input.len()) {
            let avail = input.len().saturating_sub(src_off).min(tmpl_len);
            raw_bytes[..avail].copy_from_slice(&input[src_off..src_off + avail]);
        }
    }
    Some(StaticTlsTemplate {
        raw_bytes,
        size_of_zero_fill,
        characteristics,
    })
}

fn build_gap_patch_blob(input: &[u8], shadow: &[u8]) -> Vec<u8> {
    let mut patches: Vec<(u32, &[u8])> = Vec::new();
    let mut i = 0usize;
    let n = input.len();
    while i < n {
        if input[i] == shadow[i] {
            i += 1;
            continue;
        }
        let start = i;
        while i < n {
            if input[i] != shadow[i] {
                i += 1;
            } else {
                let mut eq_run = 0usize;
                while i + eq_run < n && input[i + eq_run] == shadow[i + eq_run] && eq_run < 16 {
                    eq_run += 1;
                }
                if eq_run >= 16 || i + eq_run >= n {
                    break;
                }
                i += eq_run;
            }
        }
        patches.push((start as u32, &input[start..i]));
    }

    if patches.is_empty() {
        return Vec::new();
    }

    let mut blob = Vec::new();
    blob.extend_from_slice(&(patches.len() as u32).to_le_bytes());
    for (off, slice) in patches {
        blob.extend_from_slice(&off.to_le_bytes());
        blob.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        blob.extend_from_slice(slice);
    }
    blob
}

fn apply_gap_patch_blob(restored: &mut [u8], blob: &[u8]) -> Result<(), String> {
    if blob.len() < 4 {
        return Err("Truncated ext_meta patch count".to_string());
    }
    let count = read_u32_le(blob, 0)? as usize;
    let mut cur = 4usize;
    for _ in 0..count {
        if cur + 8 > blob.len() {
            return Err("Truncated ext_meta patch header".to_string());
        }
        let off = read_u32_le(blob, cur)? as usize;
        let len = read_u32_le(blob, cur + 4)? as usize;
        cur += 8;
        if cur + len > blob.len() {
            return Err("Truncated ext_meta patch payload".to_string());
        }
        if off.saturating_add(len) > restored.len() {
            return Err("ext_meta patch exceeds original file size".to_string());
        }
        restored[off..off + len].copy_from_slice(&blob[cur..cur + len]);
        cur += len;
    }
    Ok(())
}

pub fn pack_pe(input: &[u8], opts: &PackOptions) -> Result<(Vec<u8>, PackReport), String> {
    if input.len() > u32::MAX as usize {
        return Err("Input file exceeds 4 GiB PE32+ limit".to_string());
    }
    let parsed = ParsedPe64::parse(input)?;
    let is_dll = (parsed.characteristics & IMAGE_FILE_DLL) != 0;
    if !is_dll && parsed.entry_point_rva == 0 {
        return Err("Input PE executable has zero AddressOfEntryPoint".to_string());
    }
    if parsed.data_dirs[DIR_COM_DESCRIPTOR].rva != 0 {
        return Err(
            ".NET CLR assemblies are not supported by native PE32+ section packing".to_string(),
        );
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
            let span = if s.virtual_size > 0 {
                s.virtual_size
            } else {
                s.raw_size.max(1)
            };
            align_up_u32(s.virtual_address.saturating_add(span), sec_align)
        })
        .max()
        .unwrap_or(sec_align)
        .max(align_up_u32(parsed.size_of_image, sec_align));

    let kiwip0_va = first_sec_va;
    let kiwip0_vsize = orig_img_end.saturating_sub(kiwip0_va);
    let stub_sec_va = align_up_u32(orig_img_end, sec_align);

    let has_aslr = (parsed.characteristics & IMAGE_FILE_RELOCS_STRIPPED) == 0
        && parsed.data_dirs[DIR_BASERELOC].rva != 0
        && parsed.data_dirs[DIR_BASERELOC].size >= 8;

    let static_tls = extract_static_tls_template(&parsed, input);
    let runtime_overlay = if opts.preserve_overlay {
        parsed.runtime_overlay_range(input.len())
    } else {
        None
    };

    let mut sec_stats = Vec::with_capacity(parsed.sections.len());
    let mut comp_blobs: Vec<(Vec<u8>, u32, u32, bool, bool, bool)> =
        Vec::with_capacity(parsed.sections.len());
    let mut any_bcj = false;
    let mut any_bcj_jcc = false;
    let mut runtime_fnv64 = FNV64_OFFSET;

    let orig_hdr_len = (parsed.size_of_headers as usize).min(input.len());
    let mut shadow = vec![0u8; input.len()];
    shadow[..orig_hdr_len].copy_from_slice(&input[..orig_hdr_len]);

    for (idx, sec) in parsed.sections.iter().enumerate() {
        let raw_start = sec.raw_offset as usize;
        let raw_avail = if sec.raw_size > 0 && raw_start < input.len() {
            (sec.raw_size as usize).min(input.len() - raw_start)
        } else {
            0
        };
        let runtime_vsize = if sec.virtual_size > 0 {
            sec.virtual_size
        } else {
            sec.raw_size
        };
        let runtime_copy_len = if sec.virtual_size > 0 {
            raw_avail.min(sec.virtual_size as usize)
        } else {
            raw_avail
        };
        let slice = if runtime_copy_len > 0 {
            &input[raw_start..raw_start + runtime_copy_len]
        } else {
            &[]
        };
        if !slice.is_empty() {
            shadow[raw_start..raw_start + slice.len()].copy_from_slice(slice);
            runtime_fnv64 = fnv1a_64_update(runtime_fnv64, slice);
        }

        let (mut payload, stored_raw, bcj_filtered, bcj_jcc_filtered) = if slice.is_empty() {
            (Vec::new(), false, false, false)
        } else {
            let plain_comp = lz4_compress_block_with_level(slice, opts.level);
            let is_exec = (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
            let (best_comp, used_bcj, used_jcc) = if opts.bcj && is_exec && slice.len() >= 64 {
                let mut filt_e8 = slice.to_vec();
                bcj_x64_encode(&mut filt_e8);
                let comp_e8 = lz4_compress_block_with_level(&filt_e8, opts.level);

                let mut filt_jcc = slice.to_vec();
                bcj_x64_jcc_encode(&mut filt_jcc);
                let comp_jcc = lz4_compress_block_with_level(&filt_jcc, opts.level);

                if comp_jcc.len() < comp_e8.len() && comp_jcc.len() < plain_comp.len() {
                    (comp_jcc, true, true)
                } else if comp_e8.len() < plain_comp.len() {
                    (comp_e8, true, false)
                } else {
                    (plain_comp, false, false)
                }
            } else {
                (plain_comp, false, false)
            };
            if best_comp.len() < slice.len() {
                if used_bcj {
                    any_bcj = true;
                }
                if used_jcc {
                    any_bcj_jcc = true;
                }
                (best_comp, false, used_bcj, used_jcc)
            } else {
                (slice.to_vec(), true, false, false)
            }
        };

        let orig_ent = shannon_entropy(slice);
        if opts.encrypt && !payload.is_empty() {
            apply_cipher_mask(
                &mut payload,
                section_stream_key(stream_key, idx as u64),
                opts.cipher,
            );
        }
        let packed_ent = shannon_entropy(&payload);
        let ratio = if slice.is_empty() {
            100.0
        } else {
            ((payload.len() as f64 / slice.len() as f64) * 1000.0).round() / 10.0
        };

        sec_stats.push(SectionStat {
            name: sec.name.clone(),
            virtual_address: sec.virtual_address,
            virtual_size: runtime_vsize,
            raw_size: runtime_copy_len as u32,
            compressed_size: payload.len() as u32,
            stored_raw,
            bcj_filtered,
            bcj_jcc_filtered,
            ratio_pct: ratio,
            win_protect: sec.to_win_protect(),
            orig_entropy: orig_ent,
            packed_entropy: packed_ent,
        });
        comp_blobs.push((
            payload,
            runtime_copy_len as u32,
            runtime_vsize,
            stored_raw,
            bcj_filtered,
            bcj_jcc_filtered,
        ));
    }

    let mut orig_hdr_comp = lz4_compress_block_with_level(&input[..orig_hdr_len], opts.level);
    if opts.encrypt {
        apply_cipher_mask(
            &mut orig_hdr_comp,
            section_stream_key(stream_key, 0xFFFF),
            opts.cipher,
        );
    }

    let ext_meta_raw = build_gap_patch_blob(input, &shadow);
    let mut ext_meta_comp = if ext_meta_raw.is_empty() {
        Vec::new()
    } else {
        lz4_compress_block_with_level(&ext_meta_raw, opts.level)
    };
    if opts.encrypt && !ext_meta_comp.is_empty() {
        apply_cipher_mask(
            &mut ext_meta_comp,
            section_stream_key(stream_key, 0xFFFE),
            opts.cipher,
        );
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

    let outer_reloc_off = align_up_usize(stub_sec.len(), 4);
    let outer_reloc_size = if has_aslr {
        if static_tls.is_some() {
            16usize
        } else {
            12usize
        }
    } else {
        0usize
    };
    stub_sec.resize(outer_reloc_off + outer_reloc_size, 0);
    let outer_reloc_rva = if outer_reloc_size > 0 {
        stub_sec_va + outer_reloc_off as u32
    } else {
        0
    };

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

    let init_state_rva = if is_dll {
        let init_off = align_up_usize(data_sec.len(), 4);
        data_sec.resize(init_off + 4, 0);
        data_sec_va + init_off as u32
    } else {
        0
    };

    let mut outer_tls_dir_rva = 0u32;
    let mut outer_tls_idx_rva = 0u32;
    if let Some(ref tls) = static_tls {
        let idx_off = align_up_usize(data_sec.len(), 4);
        data_sec.resize(idx_off + 4, 0);
        outer_tls_idx_rva = data_sec_va + idx_off as u32;

        let dir_off = align_up_usize(data_sec.len(), 8);
        data_sec.resize(dir_off + 40, 0);
        outer_tls_dir_rva = data_sec_va + dir_off as u32;

        let tmpl_off = align_up_usize(data_sec.len(), 16);
        data_sec.resize(tmpl_off, 0);
        let tmpl_rva = data_sec_va + tmpl_off as u32;
        data_sec.extend_from_slice(&tls.raw_bytes);
        let tmpl_end_rva = tmpl_rva + tls.raw_bytes.len() as u32;

        write_u64_le(
            &mut data_sec,
            dir_off,
            parsed.image_base.wrapping_add(u64::from(tmpl_rva)),
        );
        write_u64_le(
            &mut data_sec,
            dir_off + 8,
            parsed.image_base.wrapping_add(u64::from(tmpl_end_rva)),
        );
        write_u64_le(
            &mut data_sec,
            dir_off + 16,
            parsed.image_base.wrapping_add(u64::from(outer_tls_idx_rva)),
        );
        write_u64_le(&mut data_sec, dir_off + 24, 0);
        write_u32_le(&mut data_sec, dir_off + 32, tls.size_of_zero_fill);
        write_u32_le(&mut data_sec, dir_off + 36, tls.characteristics);

        if has_aslr {
            write_u32_le(&mut stub_sec, outer_reloc_off, data_sec_va);
            write_u32_le(&mut stub_sec, outer_reloc_off + 4, 16);
            write_u16_le(
                &mut stub_sec,
                outer_reloc_off + 8,
                0xA000 | (dir_off as u16),
            );
            write_u16_le(
                &mut stub_sec,
                outer_reloc_off + 10,
                0xA000 | ((dir_off + 8) as u16),
            );
            write_u16_le(
                &mut stub_sec,
                outer_reloc_off + 12,
                0xA000 | ((dir_off + 16) as u16),
            );
            write_u16_le(&mut stub_sec, outer_reloc_off + 14, 0);
        }
    } else if has_aslr {
        write_u32_le(&mut stub_sec, outer_reloc_off, stub_sec_va);
        write_u32_le(&mut stub_sec, outer_reloc_off + 4, 12);
    }

    write_u32_le(&mut stub_sec, imp_dir_off, stub_sec_va + ilt_off as u32);
    write_u32_le(&mut stub_sec, imp_dir_off + 4, 0);
    write_u32_le(&mut stub_sec, imp_dir_off + 8, 0);
    write_u32_le(&mut stub_sec, imp_dir_off + 12, dll_name_rva);
    write_u32_le(&mut stub_sec, imp_dir_off + 16, stub_iat_rva);

    let orig_hdr_data_off = align_up_usize(data_sec.len(), 8);
    data_sec.resize(orig_hdr_data_off, 0);
    let orig_hdr_rva = data_sec_va + orig_hdr_data_off as u32;
    data_sec.extend_from_slice(&orig_hdr_comp);

    let ext_meta_rva = if !ext_meta_comp.is_empty() {
        let ext_off = align_up_usize(data_sec.len(), 8);
        data_sec.resize(ext_off, 0);
        let rva = data_sec_va + ext_off as u32;
        data_sec.extend_from_slice(&ext_meta_comp);
        rva
    } else {
        0
    };

    for (
        idx,
        (sec, (blob, runtime_copy_len, runtime_vsize, stored_raw, bcj_filtered, bcj_jcc_filtered)),
    ) in parsed.sections.iter().zip(comp_blobs.iter()).enumerate()
    {
        let comp_off = align_up_usize(data_sec.len(), 8);
        data_sec.resize(comp_off, 0);
        let comp_rva = if blob.is_empty() {
            0
        } else {
            let rva = data_sec_va + comp_off as u32;
            data_sec.extend_from_slice(blob);
            rva
        };

        let prot_field = (sec.to_win_protect() & SEC_PROT_MASK)
            | if *stored_raw { SEC_FLAG_STORED } else { 0 }
            | if *bcj_filtered { SEC_FLAG_BCJ } else { 0 }
            | if *bcj_jcc_filtered {
                SEC_FLAG_BCJ_JCC
            } else {
                0
            };
        let d_off = sec_table_off + idx * SEC_DESC_SIZE;
        write_u32_le(&mut stub_sec, d_off, sec.virtual_address);
        write_u32_le(&mut stub_sec, d_off + 4, *runtime_copy_len);
        write_u32_le(&mut stub_sec, d_off + 8, comp_rva);
        write_u32_le(&mut stub_sec, d_off + 12, blob.len() as u32);
        write_u32_le(&mut stub_sec, d_off + 16, *runtime_vsize);
        write_u32_le(&mut stub_sec, d_off + 20, prot_field);
        write_u32_le(&mut stub_sec, d_off + 24, sec.raw_offset);
        write_u32_le(&mut stub_sec, d_off + 28, sec.raw_size);
    }

    let data_sec_vsize = data_sec.len() as u32;
    let data_sec_raw_size = align_up_usize(data_sec.len(), file_align as usize);
    data_sec.resize(data_sec_raw_size, 0);

    let rsrc_sec_va = align_up_u32(data_sec_va.saturating_add(data_sec_vsize.max(1)), sec_align);
    let rsrc_sec_raw = if opts.keep_resources {
        build_preserved_rsrc_section(&parsed, input, rsrc_sec_va)
    } else {
        None
    };

    let has_rsrc = rsrc_sec_raw.is_some();
    let overlay_bytes = runtime_overlay.map(|(s, e)| e - s).unwrap_or(0);
    let mut flags = FLAG_STATIC_META;
    if opts.encrypt {
        flags |= FLAG_ENCRYPTED;
        if opts.cipher == StreamCipher::Arx {
            flags |= FLAG_ARX_STREAM;
        }
    }
    if !ext_meta_comp.is_empty() {
        flags |= FLAG_HAS_EXT_META;
    }
    if has_rsrc {
        flags |= FLAG_KEEP_RESOURCES;
    }
    if overlay_bytes > 0 {
        flags |= FLAG_OVERLAY_APPENDED;
    }
    if opts.level == CompressionLevel::Hc {
        flags |= FLAG_LZ4_HC;
    }
    if any_bcj {
        flags |= FLAG_BCJ_X64;
    }
    if any_bcj_jcc {
        flags |= FLAG_BCJ_JCC;
    }
    if is_dll {
        flags |= FLAG_IS_DLL;
    }
    if opts.runtime_integrity {
        flags |= FLAG_RUNTIME_HASH;
    }
    if opts.wipe_packed {
        flags |= FLAG_WIPE_PACKED;
    }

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
    write_u32_le(&mut stub_sec, 120, ext_meta_rva);
    write_u32_le(&mut stub_sec, 124, ext_meta_comp.len() as u32);
    write_u32_le(&mut stub_sec, 128, outer_tls_idx_rva);
    write_u32_le(&mut stub_sec, 132, ext_meta_raw.len() as u32);
    write_u32_le(&mut stub_sec, 136, overlay_bytes as u32);
    write_u32_le(&mut stub_sec, 140, init_state_rva);
    write_u64_le(
        &mut stub_sec,
        144,
        if opts.runtime_integrity {
            runtime_fnv64
        } else {
            0
        },
    );
    write_u64_le(&mut stub_sec, 152, 0);

    let out_sec_count: u16 = if has_rsrc { 4 } else { 3 };
    let out_hdr_size = align_up_usize(
        parsed.section_table_offset + usize::from(out_sec_count) * 40,
        file_align as usize,
    );
    if out_hdr_size > kiwip0_va as usize {
        return Err(format!(
            "Output PE headers (0x{out_hdr_size:x}) overlap first section RVA (0x{kiwip0_va:x})"
        ));
    }

    let mut out = vec![0u8; out_hdr_size];
    let copy_hdr_len = parsed.section_table_offset.min(input.len()).min(out.len());
    out[..copy_hdr_len].copy_from_slice(&input[..copy_hdr_len]);

    let stub_raw_off = out.len();
    out.extend_from_slice(&stub_sec);
    let data_raw_off = out.len();
    out.extend_from_slice(&data_sec);

    let (rsrc_vsize, rsrc_raw_size, rsrc_raw_off, final_image_size) = if let Some(mut rsrc_bytes) =
        rsrc_sec_raw
    {
        let vsize = rsrc_bytes.len() as u32;
        let raw_sz = align_up_usize(rsrc_bytes.len(), file_align as usize);
        rsrc_bytes.resize(raw_sz, 0);
        let raw_off = out.len();
        out.extend_from_slice(&rsrc_bytes);
        let img_end = align_up_u32(rsrc_sec_va.saturating_add(vsize.max(1)), sec_align);
        (vsize, raw_sz, raw_off, img_end)
    } else {
        let img_end = align_up_u32(data_sec_va.saturating_add(data_sec_vsize.max(1)), sec_align);
        (0, 0, 0, img_end)
    };

    if let Some((ov_start, ov_end)) = runtime_overlay {
        out.extend_from_slice(&input[ov_start..ov_end]);
    }

    write_u16_le(&mut out, parsed.coff_offset + 2, out_sec_count);
    write_u32_le(&mut out, parsed.coff_offset + 8, 0);
    write_u32_le(&mut out, parsed.coff_offset + 12, 0);
    write_u32_le(
        &mut out,
        parsed.optional_offset + 4,
        stub_sec_raw_size as u32,
    );
    write_u32_le(
        &mut out,
        parsed.optional_offset + 8,
        (data_sec_raw_size + rsrc_raw_size) as u32,
    );
    write_u32_le(&mut out, parsed.optional_offset + 12, kiwip0_vsize);
    write_u32_le(&mut out, parsed.optional_offset + 16, stub_entry_rva);
    write_u32_le(&mut out, parsed.optional_offset + 20, stub_sec_va);
    write_u32_le(&mut out, parsed.optional_offset + 56, final_image_size);
    write_u32_le(&mut out, parsed.optional_offset + 60, out_hdr_size as u32);

    let mut clean_dll_chars = parsed.dll_characteristics
        & !(IMAGE_DLLCHARACTERISTICS_GUARD_CF | IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY);
    clean_dll_chars |= IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    if has_aslr {
        clean_dll_chars |= IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
    } else {
        clean_dll_chars &= !IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
    }
    write_u16_le(&mut out, parsed.optional_offset + 70, clean_dll_chars);

    let set_dir = |buf: &mut [u8], dir_idx: usize, rva: u32, size: u32| {
        if dir_idx < parsed.num_rva_and_sizes {
            let off = parsed.data_dirs_offset + dir_idx * 8;
            write_u32_le(buf, off, rva);
            write_u32_le(buf, off + 4, size);
        }
    };

    for d in [
        DIR_RESOURCE,
        DIR_SECURITY,
        DIR_DEBUG,
        DIR_TLS,
        DIR_LOAD_CONFIG,
        DIR_BOUND_IMPORT,
        DIR_COM_DESCRIPTOR,
    ] {
        set_dir(&mut out, d, 0, 0);
    }

    set_dir(
        &mut out,
        DIR_EXPORT,
        parsed.data_dirs[DIR_EXPORT].rva,
        parsed.data_dirs[DIR_EXPORT].size,
    );
    set_dir(
        &mut out,
        DIR_IMPORT,
        stub_sec_va + imp_dir_off as u32,
        imp_dir_size as u32,
    );
    set_dir(&mut out, DIR_IAT, stub_iat_rva, stub_iat_size as u32);
    set_dir(
        &mut out,
        DIR_BASERELOC,
        outer_reloc_rva,
        outer_reloc_size as u32,
    );
    set_dir(
        &mut out,
        DIR_EXCEPTION,
        parsed.data_dirs[DIR_EXCEPTION].rva,
        parsed.data_dirs[DIR_EXCEPTION].size,
    );
    set_dir(
        &mut out,
        DIR_DELAY_IMPORT,
        parsed.data_dirs[DIR_DELAY_IMPORT].rva,
        parsed.data_dirs[DIR_DELAY_IMPORT].size,
    );
    if has_rsrc {
        set_dir(&mut out, DIR_RESOURCE, rsrc_sec_va, rsrc_vsize);
    }
    if outer_tls_dir_rva != 0 {
        set_dir(&mut out, DIR_TLS, outer_tls_dir_rva, 40);
    }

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

    let mut output_sections = vec![
        OutputSectionLayout {
            name: ".kiwip0".to_string(),
            virtual_address: kiwip0_va,
            virtual_size: kiwip0_vsize,
            raw_size: 0,
            perm: "RW-".to_string(),
        },
        OutputSectionLayout {
            name: ".kiwip1".to_string(),
            virtual_address: stub_sec_va,
            virtual_size: stub_sec_vsize,
            raw_size: stub_sec_raw_size as u32,
            perm: "R-X".to_string(),
        },
        OutputSectionLayout {
            name: ".kiwipd".to_string(),
            virtual_address: data_sec_va,
            virtual_size: data_sec_vsize,
            raw_size: data_sec_raw_size as u32,
            perm: "RW-".to_string(),
        },
    ];

    if has_rsrc {
        write_section_hdr(
            &mut out,
            parsed.section_table_offset + 120,
            b".kiwipr\0",
            rsrc_vsize,
            rsrc_sec_va,
            rsrc_raw_size as u32,
            rsrc_raw_off as u32,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        output_sections.push(OutputSectionLayout {
            name: ".kiwipr".to_string(),
            virtual_address: rsrc_sec_va,
            virtual_size: rsrc_vsize,
            raw_size: rsrc_raw_size as u32,
            perm: "R--".to_string(),
        });
    }

    let checksum = compute_pe_checksum(&out, parsed.checksum_offset);
    write_u32_le(&mut out, parsed.checksum_offset, checksum);

    if !opts.allow_expansion && out.len() >= input.len() {
        return Err(format!(
            "Packed size ({} bytes) did not shrink input ({} bytes); pass --force to write anyway",
            out.len(),
            input.len()
        ));
    }

    let sample_name = if is_dll { "packed.dll" } else { "packed.exe" };
    let (pe_lens_score, pe_lens_verdict, checksum_valid) =
        match analyze_bytes(sample_name, &out, &AnalyzeOptions::default()) {
            Ok(rep) => (
                Some(rep.triage.score),
                Some(rep.triage.verdict),
                rep.pe.checksum_valid,
            ),
            Err(_) => (None, None, false),
        };

    let ratio_pct = ((out.len() as f64 / input.len().max(1) as f64) * 1000.0).round() / 10.0;
    let report = PackReport {
        original_size: input.len(),
        packed_size: out.len(),
        ratio_pct,
        is_dll,
        encrypted: opts.encrypt,
        cipher: opts.encrypt.then_some(opts.cipher),
        compression_level: opts.level,
        bcj_enabled: any_bcj,
        bcj_jcc_enabled: any_bcj_jcc,
        runtime_integrity: opts.runtime_integrity,
        runtime_fnv64: if opts.runtime_integrity {
            runtime_fnv64
        } else {
            0
        },
        wipe_packed: opts.wipe_packed,
        stream_key,
        original_oep_rva: parsed.entry_point_rva,
        stub_entry_rva,
        stub_code_size,
        original_blake3: hex_encode(&orig_blake3_bytes),
        packed_blake3: blake3_hex(&out),
        packed_sha256: sha256_hex(&out),
        aslr_enabled: has_aslr,
        resources_preserved: has_rsrc,
        resource_bytes: rsrc_vsize as usize,
        static_tls_bridged: outer_tls_dir_rva != 0,
        overlay_preserved: overlay_bytes > 0,
        overlay_bytes,
        sections: sec_stats,
        output_sections,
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
    ext_meta_rva: u32,
    ext_meta_comp_size: u32,
    ext_meta_raw_size: u32,
    overlay_size: u32,
    runtime_fnv64: u64,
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
    if hdr_off + 128 > packed.len() {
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

    let (ext_meta_rva, ext_meta_comp_size, ext_meta_raw_size, overlay_size) =
        if (flags & FLAG_HAS_EXT_META) != 0 || hdr_off + PACK_HEADER_SIZE <= packed.len() {
            let rva = read_u32_le(packed, hdr_off + 120).unwrap_or(0);
            let csz = read_u32_le(packed, hdr_off + 124).unwrap_or(0);
            let rsz = if hdr_off + 136 <= packed.len() {
                read_u32_le(packed, hdr_off + 132).unwrap_or(0)
            } else {
                0
            };
            let ov = if hdr_off + 140 <= packed.len() {
                read_u32_le(packed, hdr_off + 136).unwrap_or(0)
            } else {
                0
            };
            (rva, csz, rsz, ov)
        } else {
            (0, 0, 0, 0)
        };

    let runtime_fnv64 = if (flags & FLAG_RUNTIME_HASH) != 0 && hdr_off + 152 <= packed.len() {
        read_u64_le(packed, hdr_off + 144).unwrap_or(0)
    } else {
        0
    };

    let sec_table_off = pe
        .rva_to_offset(sec_table_rva, packed.len())
        .ok_or("Invalid section table RVA in KIWIPK01 header")?;
    if sec_table_off + (section_count as usize) * SEC_DESC_SIZE > packed.len() {
        return Err("Truncated packed section table".to_string());
    }

    let mut records = Vec::with_capacity(section_count as usize);
    for i in 0..(section_count as usize) {
        let d = sec_table_off + i * SEC_DESC_SIZE;
        let raw_prot = read_u32_le(packed, d + 20)?;
        records.push(PackedSectionRecord {
            dest_rva: read_u32_le(packed, d)?,
            unpacked_size: read_u32_le(packed, d + 4)?,
            comp_rva: read_u32_le(packed, d + 8)?,
            comp_size: read_u32_le(packed, d + 12)?,
            virtual_size: read_u32_le(packed, d + 16)?,
            win_protect: raw_prot & SEC_PROT_MASK,
            stored_raw: (raw_prot & SEC_FLAG_STORED) != 0,
            bcj_filtered: (raw_prot & (SEC_FLAG_BCJ | SEC_FLAG_BCJ_JCC)) != 0,
            bcj_jcc_filtered: (raw_prot & SEC_FLAG_BCJ_JCC) != 0,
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
            ext_meta_rva,
            ext_meta_comp_size,
            ext_meta_raw_size,
            overlay_size,
            runtime_fnv64,
            records,
        },
    ))
}

pub fn inspect_packed(packed: &[u8]) -> Result<PackInfo, String> {
    let (_, meta) = parse_pack_meta(packed)?;
    let ratio_pct =
        ((packed.len() as f64 / f64::from(meta.orig_file_size.max(1))) * 1000.0).round() / 10.0;
    let encrypted = (meta.flags & FLAG_ENCRYPTED) != 0;
    let cipher = if encrypted {
        Some(if (meta.flags & FLAG_ARX_STREAM) != 0 {
            StreamCipher::Arx
        } else {
            StreamCipher::Lcg
        })
    } else {
        None
    };
    Ok(PackInfo {
        magic: String::from_utf8_lossy(&PACK_MAGIC).into_owned(),
        flags: meta.flags,
        is_dll: (meta.flags & FLAG_IS_DLL) != 0,
        encrypted,
        cipher,
        lz4_hc: (meta.flags & FLAG_LZ4_HC) != 0,
        bcj_enabled: (meta.flags & (FLAG_BCJ_X64 | FLAG_BCJ_JCC)) != 0,
        bcj_jcc_enabled: (meta.flags & FLAG_BCJ_JCC) != 0,
        runtime_integrity: (meta.flags & FLAG_RUNTIME_HASH) != 0,
        runtime_fnv64: meta.runtime_fnv64,
        wipe_packed: (meta.flags & FLAG_WIPE_PACKED) != 0,
        resources_preserved: (meta.flags & FLAG_KEEP_RESOURCES) != 0,
        overlay_appended: (meta.flags & FLAG_OVERLAY_APPENDED) != 0,
        section_count: meta.section_count,
        orig_oep_rva: meta.orig_oep_rva,
        stub_entry_rva: meta.stub_entry_rva,
        stub_code_size: meta.stub_code_size,
        orig_image_base: meta.orig_image_base,
        orig_file_size: meta.orig_file_size,
        packed_file_size: packed.len(),
        overlay_size: meta.overlay_size,
        ratio_pct,
        orig_blake3: hex_encode(&meta.orig_blake3),
        sections: meta.records,
    })
}

pub fn unpack_pe(packed: &[u8]) -> Result<(Vec<u8>, UnpackReport), String> {
    let (pe, meta) = parse_pack_meta(packed)?;
    let encrypted = (meta.flags & FLAG_ENCRYPTED) != 0;
    let cipher = if (meta.flags & FLAG_ARX_STREAM) != 0 {
        StreamCipher::Arx
    } else {
        StreamCipher::Lcg
    };

    let hdr_data_off = pe
        .rva_to_offset(meta.orig_hdr_rva, packed.len())
        .ok_or("Invalid orig_headers_rva")?;
    let hdr_end = hdr_data_off
        .saturating_add(meta.orig_hdr_comp_size as usize)
        .min(packed.len());
    let mut hdr_comp = packed[hdr_data_off..hdr_end].to_vec();
    if encrypted {
        apply_cipher_mask(
            &mut hdr_comp,
            section_stream_key(meta.stream_key, 0xFFFF),
            cipher,
        );
    }
    let orig_headers = lz4_decompress_block(&hdr_comp, meta.orig_hdr_raw_size as usize)?;

    let mut restored = vec![0u8; meta.orig_file_size as usize];
    let copy_hdr = orig_headers.len().min(restored.len());
    restored[..copy_hdr].copy_from_slice(&orig_headers[..copy_hdr]);

    let mut check_fnv64 = FNV64_OFFSET;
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
            apply_cipher_mask(
                &mut comp,
                section_stream_key(meta.stream_key, idx as u64),
                cipher,
            );
        }
        let mut unpacked = if rec.stored_raw {
            if comp.len() != rec.unpacked_size as usize {
                return Err(format!("Stored section {idx} length mismatch"));
            }
            comp
        } else {
            lz4_decompress_block(&comp, rec.unpacked_size as usize)?
        };
        if rec.bcj_jcc_filtered {
            bcj_x64_jcc_decode(&mut unpacked);
        } else if rec.bcj_filtered {
            bcj_x64_decode(&mut unpacked);
        }
        check_fnv64 = fnv1a_64_update(check_fnv64, &unpacked);
        let dst_off = rec.orig_raw_offset as usize;
        if dst_off.saturating_add(unpacked.len()) > restored.len() {
            return Err(format!("Section {idx} exceeds original file size"));
        }
        restored[dst_off..dst_off + unpacked.len()].copy_from_slice(&unpacked);
    }

    if (meta.flags & FLAG_RUNTIME_HASH) != 0 && check_fnv64 != meta.runtime_fnv64 {
        return Err(format!(
            "Runtime FNV-1a64 integrity mismatch: expected 0x{:016x}, got 0x{:016x}",
            meta.runtime_fnv64, check_fnv64
        ));
    }

    if (meta.flags & FLAG_HAS_EXT_META) != 0 && meta.ext_meta_comp_size > 0 {
        let ext_off = pe
            .rva_to_offset(meta.ext_meta_rva, packed.len())
            .ok_or("Invalid ext_meta_rva")?;
        let ext_end = ext_off.saturating_add(meta.ext_meta_comp_size as usize);
        if ext_end > packed.len() {
            return Err("Truncated ext_meta payload".to_string());
        }
        let mut ext_comp = packed[ext_off..ext_end].to_vec();
        if encrypted {
            apply_cipher_mask(
                &mut ext_comp,
                section_stream_key(meta.stream_key, 0xFFFE),
                cipher,
            );
        }
        let ext_raw = lz4_decompress_block(&ext_comp, meta.ext_meta_raw_size as usize)?;
        apply_gap_patch_blob(&mut restored, &ext_raw)?;
    }

    let got_blake3 = *blake3::hash(&restored).as_bytes();
    if got_blake3 != meta.orig_blake3 {
        return Err(format!(
            "BLAKE3 integrity check failed: expected {}, got {}",
            hex_encode(&meta.orig_blake3),
            hex_encode(&got_blake3)
        ));
    }

    let restored_size = restored.len();
    Ok((
        restored,
        UnpackReport {
            packed_size: packed.len(),
            restored_size,
            blake3: hex_encode(&got_blake3),
            integrity_verified: true,
        },
    ))
}

pub fn verify_packed(packed: &[u8]) -> Result<UnpackReport, String> {
    let (_, rep) = unpack_pe(packed)?;
    Ok(rep)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StubDisasmLine {
    pub rva: String,
    pub bytes: String,
    pub text: String,
}

pub fn disassemble_packed_stub(
    packed: &[u8],
    max_insns: usize,
) -> Result<Vec<StubDisasmLine>, String> {
    let (pe, meta) = parse_pack_meta(packed)?;
    let off = pe
        .rva_to_offset(meta.stub_entry_rva, packed.len())
        .ok_or("Invalid stub entry RVA")?;
    let end = off
        .saturating_add(meta.stub_code_size as usize)
        .min(packed.len());
    let base_va = pe.image_base.wrapping_add(u64::from(meta.stub_entry_rva));
    let lines = pe_lens::disasm::disassemble_entry(&packed[off..end], 0, base_va, true, max_insns)
        .into_iter()
        .map(|i| {
            let rva = i.va.saturating_sub(pe.image_base);
            StubDisasmLine {
                rva: format!("0x{rva:08x}"),
                bytes: i.bytes_hex,
                text: if i.operands.is_empty() {
                    i.mnemonic
                } else {
                    format!("{} {}", i.mnemonic, i.operands)
                },
            }
        })
        .collect();
    Ok(lines)
}
