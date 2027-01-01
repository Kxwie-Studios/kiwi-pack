use std::time::{SystemTime, UNIX_EPOCH};

use pe_lens::{analyze_bytes, AnalyzeOptions};

use crate::bcj::{
    bcj_x64_decode, bcj_x64_encode, bcj_x64_jcc_decode, bcj_x64_jcc_encode, bcj_x64_rip_decode,
    bcj_x64_rip_encode, delta4_decode, delta4_encode, delta8_decode, delta8_encode,
};
use crate::compress::{
    apply_arx_cbc_encrypt, apply_cipher_decrypt, apply_cipher_encrypt, fnv1a_64_update,
    lz4_compress_block_with_level, lz4_decompress_block, section_stream_key, ArxCbcParams,
    FNV64_OFFSET, FNV64_PRIME, POST_XFORM_SALT,
};
use crate::pe::{
    align_up_u32, align_up_usize, compute_pe_checksum, read_u16_le, read_u32_le, read_u64_le,
    write_u16_le, write_u32_le, write_u64_le, ParsedPe64, DIR_BASERELOC, DIR_BOUND_IMPORT,
    DIR_COM_DESCRIPTOR, DIR_DEBUG, DIR_DELAY_IMPORT, DIR_EXCEPTION, DIR_EXPORT, DIR_IAT,
    DIR_IMPORT, DIR_LOAD_CONFIG, DIR_RESOURCE, DIR_SECURITY, DIR_TLS,
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,
    IMAGE_DLLCHARACTERISTICS_GUARD_CF, IMAGE_DLLCHARACTERISTICS_NX_COMPAT, IMAGE_FILE_DLL,
    IMAGE_FILE_RELOCS_STRIPPED, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE, PAGE_READONLY, PAGE_READWRITE,
};
use crate::resources::build_preserved_rsrc_section;
use crate::stub::{
    build_x64_unpacker_stub_hardened, RipFixup, StubBuildConfig, StubHardeningConfig, StubRegAlloc,
    DESC_SIZE, DESC_SIZE_V2,
};
use crate::{
    blake3_hex, hex_encode, sha256_hex, shannon_entropy, CompressionLevel, OutputSectionLayout,
    PackInfo, PackOptions, PackReport, PackedSectionRecord, PayloadVerifyReport, SectionStat,
    StreamCipher, UnpackReport, FLAG_ARX_CBC, FLAG_ARX_STREAM, FLAG_BCJ_JCC, FLAG_BCJ_RIP,
    FLAG_BCJ_X64, FLAG_CHAIN_KEYS, FLAG_DELTA_FILTER, FLAG_ENCRYPTED, FLAG_HASH_OEP,
    FLAG_HAS_EXT_META, FLAG_IS_DLL, FLAG_KEEP_RESOURCES, FLAG_LZ4_HC, FLAG_LZ4_MAX,
    FLAG_OVERLAY_APPENDED, FLAG_POST_XFORM, FLAG_RUNTIME_HASH, FLAG_STATIC_META, FLAG_STOLEN_OEP,
    FLAG_VERIFY_SECTIONS, FLAG_WIPE_PACKED, PACK_MAGIC, PACK_MAGIC_V2, SEC_FLAG_BCJ,
    SEC_FLAG_BCJ_JCC, SEC_FLAG_BCJ_RIP, SEC_FLAG_DELTA4, SEC_FLAG_DELTA8, SEC_FLAG_STORED,
    SEC_PROT_MASK,
};

const PACK_HEADER_SIZE_V1: usize = 160;
const PACK_HEADER_SIZE_V2: usize = 192;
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
    has_raw_range: bool,
    raw_bytes: Vec<u8>,
    size_of_zero_fill: u32,
    characteristics: u32,
    callbacks_count: usize,
}

fn count_tls_callbacks(pe: &ParsedPe64, input: &[u8], callbacks_va: u64) -> usize {
    if callbacks_va == 0 || callbacks_va < pe.image_base {
        return 0;
    }
    let Ok(rva) = u32::try_from(callbacks_va - pe.image_base) else {
        return 0;
    };
    let Some(mut off) = pe.rva_to_offset(rva, input.len()) else {
        return 0;
    };
    let mut count = 0usize;
    while count < 64 && off + 8 <= input.len() {
        let Ok(ptr) = read_u64_le(input, off) else {
            break;
        };
        if ptr == 0 {
            break;
        }
        count += 1;
        off += 8;
    }
    count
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
    let callbacks_va = read_u64_le(input, off + 24).ok()?;
    let size_of_zero_fill = read_u32_le(input, off + 32).ok()?;
    let characteristics = read_u32_le(input, off + 36).ok()?;
    let callbacks_count = count_tls_callbacks(pe, input, callbacks_va);

    if idx_va == 0 {
        return None;
    }

    if start_va == 0 && end_va == 0 {
        if callbacks_count == 0 && size_of_zero_fill == 0 {
            return None;
        }
        return Some(StaticTlsTemplate {
            has_raw_range: false,
            raw_bytes: Vec::new(),
            size_of_zero_fill,
            characteristics,
            callbacks_count,
        });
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
        has_raw_range: true,
        raw_bytes,
        size_of_zero_fill,
        characteristics,
        callbacks_count,
    })
}

struct DelayImportInfo {
    count: usize,
    writable_rvas: Vec<u32>,
}

fn inspect_delay_imports(pe: &ParsedPe64, input: &[u8]) -> DelayImportInfo {
    let dir = pe.data_dirs[DIR_DELAY_IMPORT];
    if dir.rva == 0 || dir.size < 32 {
        return DelayImportInfo {
            count: 0,
            writable_rvas: Vec::new(),
        };
    }
    let Some(base_off) = pe.rva_to_offset(dir.rva, input.len()) else {
        return DelayImportInfo {
            count: 0,
            writable_rvas: Vec::new(),
        };
    };
    let max_entries = ((dir.size as usize) / 32).min(256);
    let mut count = 0usize;
    let mut writable_rvas = Vec::new();
    for i in 0..max_entries {
        let off = base_off + i * 32;
        if off + 32 > input.len() {
            break;
        }
        let Ok(attrs) = read_u32_le(input, off) else {
            break;
        };
        let Ok(sz_name) = read_u32_le(input, off + 4) else {
            break;
        };
        if sz_name == 0 {
            break;
        }
        count += 1;
        let Ok(phmod) = read_u32_le(input, off + 8) else {
            continue;
        };
        let Ok(p_iat) = read_u32_le(input, off + 12) else {
            continue;
        };
        if (attrs & 1) != 0 {
            if phmod != 0 {
                writable_rvas.push(phmod);
            }
            if p_iat != 0 {
                writable_rvas.push(p_iat);
            }
        }
    }
    DelayImportInfo {
        count,
        writable_rvas,
    }
}

fn extract_reloc_rva_ranges(pe: &ParsedPe64, input: &[u8]) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    let dir = pe.data_dirs[DIR_BASERELOC];
    if dir.rva == 0 || dir.size < 8 {
        return ranges;
    }
    let Some(base_off) = pe.rva_to_offset(dir.rva, input.len()) else {
        return ranges;
    };
    let end_off = base_off.saturating_add(dir.size as usize).min(input.len());
    let mut cur = base_off;
    while cur + 8 <= end_off {
        let Ok(page_rva) = read_u32_le(input, cur) else {
            break;
        };
        let Ok(blk_size) = read_u32_le(input, cur + 4) else {
            break;
        };
        if blk_size < 8 || cur + (blk_size as usize) > end_off {
            break;
        }
        let entries = (blk_size as usize - 8) / 2;
        for e in 0..entries {
            let Ok(word) = read_u16_le(input, cur + 8 + e * 2) else {
                break;
            };
            let kind = word >> 12;
            let off = u32::from(word & 0x0FFF);
            let rva = page_rva.saturating_add(off);
            match kind {
                10 => ranges.push((rva, rva.saturating_add(8))),
                3 => ranges.push((rva, rva.saturating_add(4))),
                _ => {}
            }
        }
        cur += blk_size as usize;
    }
    ranges
}

fn overlaps_reloc(rva_start: u32, rva_end: u32, reloc_ranges: &[(u32, u32)]) -> bool {
    reloc_ranges
        .iter()
        .any(|&(rs, re)| rva_start < re && rs < rva_end)
}

fn is_safe_relocatable_insn(
    insn: &pe_lens::disasm::DisasmInsn,
    raw: &[u8],
    rva: u32,
    reloc_ranges: &[(u32, u32)],
) -> bool {
    if raw.is_empty() || insn.mnemonic == "db" || insn.branch_target.is_some() {
        return false;
    }
    if overlaps_reloc(rva, rva.saturating_add(raw.len() as u32), reloc_ranges) {
        return false;
    }
    let mnem = insn.mnemonic.to_ascii_lowercase();
    if mnem.starts_with('j')
        || mnem.starts_with("loop")
        || matches!(
            mnem.as_str(),
            "call"
                | "ret"
                | "retn"
                | "iret"
                | "iretd"
                | "iretq"
                | "syscall"
                | "sysret"
                | "int"
                | "int3"
                | "ud2"
                | "hlt"
                | "enter"
                | "leave"
                | "cpuid"
                | "rdtsc"
        )
    {
        return false;
    }
    if insn.operands.to_ascii_lowercase().contains("rip") {
        return false;
    }
    if let Some(note) = &insn.note {
        let low = note.to_ascii_lowercase();
        if low.contains("rip")
            || low.contains("iat")
            || low.contains("branch")
            || low.contains("syscall")
            || low.contains("breakpoint")
        {
            return false;
        }
    }

    let mut i = 0usize;
    while i < raw.len() && i < 4 {
        match raw[i] {
            0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 => i += 1,
            _ => break,
        }
    }
    if i < raw.len() && (0x40..=0x4F).contains(&raw[i]) {
        i += 1;
    }
    let Some(&op) = raw.get(i) else {
        return false;
    };
    if matches!(
        op,
        0x70..=0x7F
            | 0xC2
            | 0xC3
            | 0xCA
            | 0xCB
            | 0xCC
            | 0xCD
            | 0xCE
            | 0xCF
            | 0xE0..=0xE3
            | 0xE8
            | 0xE9
            | 0xEB
            | 0xFF
    ) {
        return false;
    }
    if op == 0x0F {
        let Some(&op2) = raw.get(i + 1) else {
            return false;
        };
        if matches!(op2, 0x05 | 0x0B | 0x80..=0x8F) {
            return false;
        }
    }
    true
}

fn try_relocatable_rip_fixup(
    insn: &pe_lens::disasm::DisasmInsn,
    raw: &[u8],
    insn_rva: u32,
    offset_in_stolen: usize,
    image_size: u32,
    reloc_ranges: &[(u32, u32)],
) -> Option<RipFixup> {
    if raw.len() < 5
        || raw.len() > 15
        || insn.mnemonic == "db"
        || overlaps_reloc(
            insn_rva,
            insn_rva.saturating_add(raw.len() as u32),
            reloc_ranges,
        )
    {
        return None;
    }
    let mnem = insn.mnemonic.to_ascii_lowercase();
    if mnem.starts_with('j') || mnem.starts_with("loop") {
        return None;
    }
    if raw[0] == 0xE8 && raw.len() == 5 {
        let disp = i32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]);
        let target = (i64::from(insn_rva) + 5 + i64::from(disp)) as u32;
        if target >= 0x1000 && target < image_size {
            return Some(RipFixup {
                offset_in_stolen,
                disp_offset: 1,
                orig_target_rva: target,
                insn_len: 5,
            });
        }
        return None;
    }
    let mut i = 0usize;
    while i < raw.len() && i < 4 {
        match raw[i] {
            0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 => i += 1,
            _ => break,
        }
    }
    if i < raw.len() && (0x40..=0x4F).contains(&raw[i]) {
        i += 1;
    }
    let &op = raw.get(i)?;
    let modrm_pos = if op == 0x0F {
        let &op2 = raw.get(i + 1)?;
        if matches!(op2, 0xB6 | 0xB7 | 0xBE | 0xBF) {
            i + 2
        } else {
            return None;
        }
    } else if matches!(
        op,
        0x03 | 0x2B | 0x33 | 0x39 | 0x3B | 0x63 | 0x85 | 0x88 | 0x89 | 0x8A | 0x8B | 0x8D | 0xFF
    ) {
        i + 1
    } else {
        return None;
    };
    let &modrm = raw.get(modrm_pos)?;
    if op == 0xFF && ((modrm >> 3) & 7) != 2 {
        return None;
    }
    if (modrm & 0xC7) != 0x05 || modrm_pos + 5 != raw.len() {
        return None;
    }
    let disp_offset = modrm_pos + 1;
    let disp = i32::from_le_bytes([
        raw[disp_offset],
        raw[disp_offset + 1],
        raw[disp_offset + 2],
        raw[disp_offset + 3],
    ]);
    let target = (i64::from(insn_rva) + raw.len() as i64 + i64::from(disp)) as u32;
    if target >= 0x1000 && target < image_size {
        Some(RipFixup {
            offset_in_stolen,
            disp_offset,
            orig_target_rva: target,
            insn_len: raw.len() as u8,
        })
    } else {
        None
    }
}

struct StolenOepPlan {
    section_idx: usize,
    offset_in_sec: usize,
    bytes: Vec<u8>,
    disasm: Vec<String>,
    fixups: Vec<RipFixup>,
    has_call: bool,
}

fn extract_stolen_oep_prologue(pe: &ParsedPe64, input: &[u8]) -> Option<StolenOepPlan> {
    let oep_rva = pe.entry_point_rva;
    if oep_rva == 0 {
        return None;
    }
    let reloc_ranges = extract_reloc_rva_ranges(pe, input);

    let (sec_idx, sec) = pe.sections.iter().enumerate().find(|(_, s)| {
        let exec = (s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        let span = s.virtual_size.max(s.raw_size);
        exec && oep_rva >= s.virtual_address && oep_rva < s.virtual_address.saturating_add(span)
    })?;

    let raw_start = sec.raw_offset as usize;
    let raw_avail = if sec.raw_size > 0 && raw_start < input.len() {
        (sec.raw_size as usize).min(input.len() - raw_start)
    } else {
        0
    };
    let runtime_copy_len = if sec.virtual_size > 0 {
        raw_avail.min(sec.virtual_size as usize)
    } else {
        raw_avail
    };
    let off_in_sec = (oep_rva - sec.virtual_address) as usize;
    if off_in_sec >= runtime_copy_len {
        return None;
    }
    let avail = (runtime_copy_len - off_in_sec).min(64);
    if avail == 0 {
        return None;
    }

    let oep_slice = &input[raw_start + off_in_sec..raw_start + off_in_sec + avail];
    let decoded = pe_lens::disasm::disassemble_entry(oep_slice, oep_rva, pe.image_base, true, 12);

    let mut pos = 0usize;
    let mut disasm = Vec::new();
    let mut fixups = Vec::new();
    let mut has_call = false;
    for (count, insn) in decoded.iter().enumerate() {
        if count >= 8 || pos >= 48 {
            break;
        }
        let insn_len = insn.bytes_hex.len() / 2;
        if insn_len == 0 || pos + insn_len > oep_slice.len() {
            break;
        }
        if pos > 0 && pos + insn_len > 48 {
            break;
        }
        if insn_len > 15 {
            break;
        }
        let raw_insn = &oep_slice[pos..pos + insn_len];
        let insn_rva = oep_rva.saturating_add(pos as u32);
        if is_safe_relocatable_insn(insn, raw_insn, insn_rva, &reloc_ranges) {
        } else if let Some(fx) = try_relocatable_rip_fixup(
            insn,
            raw_insn,
            insn_rva,
            pos,
            pe.size_of_image,
            &reloc_ranges,
        ) {
            if insn.mnemonic.eq_ignore_ascii_case("call") {
                has_call = true;
            }
            fixups.push(fx);
        } else {
            break;
        }
        let text = if insn.operands.is_empty() {
            insn.mnemonic.clone()
        } else {
            format!("{} {}", insn.mnemonic, insn.operands)
        };
        disasm.push(text);
        pos += insn_len;
    }

    if pos == 0 {
        return None;
    }

    Some(StolenOepPlan {
        section_idx: sec_idx,
        offset_in_sec: off_in_sec,
        bytes: oep_slice[..pos].to_vec(),
        disasm,
        fixups,
        has_call,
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

struct PreparedBlob {
    payload: Vec<u8>,
    runtime_copy_len: u32,
    runtime_vsize: u32,
    win_protect: u32,
    stored_raw: bool,
    bcj_filtered: bool,
    bcj_jcc_filtered: bool,
    bcj_rip_filtered: bool,
    delta4_filtered: bool,
    delta8_filtered: bool,
    sec_fnv64: u64,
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
    let effective_encrypt = opts.encrypt || opts.chain_keys;
    let stream_key = if effective_encrypt {
        derive_stream_key(opts.seed, &orig_blake3_bytes)
    } else {
        0
    };
    let stub_seed = opts.seed.map(|s| if s == 0 { 1 } else { s }).unwrap_or(0);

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
    let tls_callbacks_count = static_tls.as_ref().map(|t| t.callbacks_count).unwrap_or(0);
    let delay_info = inspect_delay_imports(&parsed, input);
    let bound_imports_cleared = parsed.data_dirs[DIR_BOUND_IMPORT].rva != 0;
    let had_guard_cf = (parsed.dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;

    let stolen_plan = if opts.stolen_oep {
        extract_stolen_oep_prologue(&parsed, input)
    } else {
        None
    };

    let runtime_overlay = if opts.preserve_overlay {
        parsed.runtime_overlay_range(input.len())
    } else {
        None
    };

    let arx_cbc_params = if effective_encrypt && opts.cipher == StreamCipher::ArxCbc {
        Some(ArxCbcParams::from_seed(stream_key))
    } else {
        None
    };

    let mut post_xform_plan: Option<(usize, usize, u32, usize, u64)> = None;
    if opts.strip_meta
        && opts.runtime_integrity
        && opts.chain_keys
        && parsed.entry_point_rva != 0
        && arx_cbc_params.is_some()
    {
        if let Some((oep_sec_idx, oep_sec)) = parsed.sections.iter().enumerate().find(|(_, s)| {
            let exec = (s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
            let span = s.virtual_size.max(s.raw_size);
            exec && parsed.entry_point_rva >= s.virtual_address
                && parsed.entry_point_rva < s.virtual_address.saturating_add(span)
        }) {
            let raw_start = oep_sec.raw_offset as usize;
            let raw_avail = if oep_sec.raw_size > 0 && raw_start < input.len() {
                (oep_sec.raw_size as usize).min(input.len() - raw_start)
            } else {
                0
            };
            let copy_len = if oep_sec.virtual_size > 0 {
                raw_avail.min(oep_sec.virtual_size as usize)
            } else {
                raw_avail
            };
            let stolen_len = stolen_plan.as_ref().map(|p| p.bytes.len()).unwrap_or(0);
            let off_in_sec =
                (parsed.entry_point_rva - oep_sec.virtual_address) as usize + stolen_len;
            if off_in_sec < copy_len {
                let win_len = (copy_len - off_in_sec).min(2048);
                if win_len >= 16 && oep_sec_idx <= 0xFFFF {
                    let mut aux_fnv = FNV64_OFFSET;
                    for (j, s) in parsed.sections.iter().enumerate() {
                        if j == oep_sec_idx {
                            continue;
                        }
                        let rs = s.raw_offset as usize;
                        let ra = if s.raw_size > 0 && rs < input.len() {
                            (s.raw_size as usize).min(input.len() - rs)
                        } else {
                            0
                        };
                        let cl = if s.virtual_size > 0 {
                            ra.min(s.virtual_size as usize)
                        } else {
                            ra
                        };
                        if cl > 0 {
                            let sf = fnv1a_64_update(FNV64_OFFSET, &input[rs..rs + cl]);
                            aux_fnv = (aux_fnv ^ sf).wrapping_mul(FNV64_PRIME);
                        }
                    }
                    let xform_rva = parsed.entry_point_rva.wrapping_add(stolen_len as u32);
                    post_xform_plan = Some((oep_sec_idx, off_in_sec, xform_rva, win_len, aux_fnv));
                }
            }
        }
    }

    let mut sec_stats = Vec::with_capacity(parsed.sections.len());
    let mut comp_blobs: Vec<PreparedBlob> = Vec::with_capacity(parsed.sections.len());
    let mut any_bcj = false;
    let mut any_bcj_jcc = false;
    let mut any_bcj_rip = false;
    let mut any_delta4 = false;
    let mut any_delta8 = false;
    let mut runtime_fnv64 = FNV64_OFFSET;

    let orig_hdr_len = (parsed.size_of_headers as usize).min(input.len());
    let mut shadow = if opts.strip_meta {
        Vec::new()
    } else {
        let mut sh = vec![0u8; input.len()];
        sh[..orig_hdr_len].copy_from_slice(&input[..orig_hdr_len]);
        sh
    };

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
        let mut sec_buf = if runtime_copy_len > 0 {
            input[raw_start..raw_start + runtime_copy_len].to_vec()
        } else {
            Vec::new()
        };

        if let Some(ref plan) = stolen_plan {
            if plan.section_idx == idx && plan.offset_in_sec + plan.bytes.len() <= sec_buf.len() {
                for b in &mut sec_buf[plan.offset_in_sec..plan.offset_in_sec + plan.bytes.len()] {
                    *b = 0xCC;
                }
            }
        }

        if let (Some((px_sec, px_off, _, px_len, aux_fnv)), Some(cp)) =
            (post_xform_plan, arx_cbc_params)
        {
            if px_sec == idx && px_off + px_len <= sec_buf.len() {
                let xkey = aux_fnv ^ stream_key ^ stub_seed ^ POST_XFORM_SALT;
                apply_arx_cbc_encrypt(&mut sec_buf[px_off..px_off + px_len], xkey, cp);
            }
        }

        let prev_cum_fnv = runtime_fnv64;
        let sec_fnv64 = if !sec_buf.is_empty() {
            if !shadow.is_empty() {
                shadow[raw_start..raw_start + sec_buf.len()].copy_from_slice(&sec_buf);
            }
            runtime_fnv64 = fnv1a_64_update(runtime_fnv64, &sec_buf);
            fnv1a_64_update(FNV64_OFFSET, &sec_buf)
        } else {
            FNV64_OFFSET
        };

        let slice = sec_buf.as_slice();
        let (
            mut payload,
            stored_raw,
            bcj_filtered,
            bcj_jcc_filtered,
            bcj_rip_filtered,
            delta4_filtered,
            delta8_filtered,
        ) = if slice.is_empty() {
            (Vec::new(), false, false, false, false, false, false)
        } else {
            let plain_comp = lz4_compress_block_with_level(slice, opts.level);
            let is_exec = (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;

            if opts.bcj && is_exec && slice.len() >= 64 {
                let mut filt_e8 = slice.to_vec();
                bcj_x64_encode(&mut filt_e8);
                let comp_e8 = lz4_compress_block_with_level(&filt_e8, opts.level);

                let mut filt_jcc = slice.to_vec();
                bcj_x64_jcc_encode(&mut filt_jcc);
                let comp_jcc = lz4_compress_block_with_level(&filt_jcc, opts.level);

                let mut filt_rip = slice.to_vec();
                bcj_x64_rip_encode(&mut filt_rip);
                let comp_rip = lz4_compress_block_with_level(&filt_rip, opts.level);

                let (best, used_bcj, used_jcc, used_rip) = if comp_rip.len() < comp_jcc.len()
                    && comp_rip.len() < comp_e8.len()
                    && comp_rip.len() < plain_comp.len()
                {
                    (comp_rip, true, true, true)
                } else if comp_jcc.len() < comp_e8.len() && comp_jcc.len() < plain_comp.len() {
                    (comp_jcc, true, true, false)
                } else if comp_e8.len() < plain_comp.len() {
                    (comp_e8, true, false, false)
                } else {
                    (plain_comp, false, false, false)
                };

                if best.len() < slice.len() {
                    if used_bcj {
                        any_bcj = true;
                    }
                    if used_jcc {
                        any_bcj_jcc = true;
                    }
                    if used_rip {
                        any_bcj_rip = true;
                    }
                    (best, false, used_bcj, used_jcc, used_rip, false, false)
                } else {
                    (slice.to_vec(), true, false, false, false, false, false)
                }
            } else if opts.delta && !is_exec && slice.len() >= 64 {
                let mut filt_d4 = slice.to_vec();
                delta4_encode(&mut filt_d4);
                let comp_d4 = lz4_compress_block_with_level(&filt_d4, opts.level);

                let mut filt_d8 = slice.to_vec();
                delta8_encode(&mut filt_d8);
                let comp_d8 = lz4_compress_block_with_level(&filt_d8, opts.level);

                let (best, used_d4, used_d8) =
                    if comp_d4.len() <= comp_d8.len() && comp_d4.len() < plain_comp.len() {
                        (comp_d4, true, false)
                    } else if comp_d8.len() < plain_comp.len() {
                        (comp_d8, false, true)
                    } else {
                        (plain_comp, false, false)
                    };

                if best.len() < slice.len() {
                    if used_d4 {
                        any_delta4 = true;
                    }
                    if used_d8 {
                        any_delta8 = true;
                    }
                    (best, false, false, false, false, used_d4, used_d8)
                } else {
                    (slice.to_vec(), true, false, false, false, false, false)
                }
            } else if plain_comp.len() < slice.len() {
                (plain_comp, false, false, false, false, false, false)
            } else {
                (slice.to_vec(), true, false, false, false, false, false)
            }
        };

        let orig_ent = shannon_entropy(slice);
        if effective_encrypt && !payload.is_empty() {
            let mut sec_key = section_stream_key(stream_key, idx as u64);
            if opts.chain_keys {
                sec_key ^= prev_cum_fnv;
            }
            apply_cipher_encrypt(&mut payload, sec_key, stream_key, opts.cipher);
        }
        let packed_ent = shannon_entropy(&payload);
        let ratio = if slice.is_empty() {
            100.0
        } else {
            ((payload.len() as f64 / slice.len() as f64) * 1000.0).round() / 10.0
        };

        let mut win_protect = sec.to_win_protect();
        if had_guard_cf && win_protect == PAGE_READONLY {
            let span = runtime_vsize.max(sec.raw_size);
            let sec_end = sec.virtual_address.saturating_add(span);
            if delay_info
                .writable_rvas
                .iter()
                .any(|&r| r >= sec.virtual_address && r < sec_end)
            {
                win_protect = PAGE_READWRITE;
            }
        }

        sec_stats.push(SectionStat {
            name: sec.name.clone(),
            virtual_address: sec.virtual_address,
            virtual_size: runtime_vsize,
            raw_size: runtime_copy_len as u32,
            compressed_size: payload.len() as u32,
            stored_raw,
            bcj_filtered,
            bcj_jcc_filtered,
            bcj_rip_filtered,
            delta4_filtered,
            delta8_filtered,
            sec_fnv64,
            ratio_pct: ratio,
            win_protect,
            orig_entropy: orig_ent,
            packed_entropy: packed_ent,
        });
        comp_blobs.push(PreparedBlob {
            payload,
            runtime_copy_len: runtime_copy_len as u32,
            runtime_vsize,
            win_protect,
            stored_raw,
            bcj_filtered,
            bcj_jcc_filtered,
            bcj_rip_filtered,
            delta4_filtered,
            delta8_filtered,
            sec_fnv64,
        });
    }

    let any_delta = any_delta4 || any_delta8;
    let use_v2 = opts.level == CompressionLevel::Max
        || any_delta
        || any_bcj_rip
        || (effective_encrypt && opts.cipher == StreamCipher::ArxCbc)
        || opts.chain_keys
        || opts.strip_meta
        || stolen_plan.is_some()
        || opts.verify_sections;

    let (orig_hdr_comp, ext_meta_raw, ext_meta_comp) = if opts.strip_meta {
        (Vec::new(), Vec::new(), Vec::new())
    } else {
        let mut hdr_c = lz4_compress_block_with_level(&input[..orig_hdr_len], opts.level);
        if effective_encrypt {
            apply_cipher_encrypt(
                &mut hdr_c,
                section_stream_key(stream_key, 0xFFFF),
                stream_key,
                opts.cipher,
            );
        }
        let ext_raw = build_gap_patch_blob(input, &shadow);
        let mut ext_c = if ext_raw.is_empty() {
            Vec::new()
        } else {
            lz4_compress_block_with_level(&ext_raw, opts.level)
        };
        if effective_encrypt && !ext_c.is_empty() {
            apply_cipher_encrypt(
                &mut ext_c,
                section_stream_key(stream_key, 0xFFFE),
                stream_key,
                opts.cipher,
            );
        }
        (hdr_c, ext_raw, ext_c)
    };

    let header_size = if use_v2 {
        PACK_HEADER_SIZE_V2
    } else {
        PACK_HEADER_SIZE_V1
    };
    let desc_size = if use_v2 {
        DESC_SIZE_V2 as usize
    } else {
        DESC_SIZE as usize
    };
    let sec_table_off = header_size;
    let sec_table_size = parsed.sections.len() * desc_size;
    let header_hash_off = sec_table_off + sec_table_size;
    let header_hash_slot = if use_v2 { 8usize } else { 0usize };
    let imp_dir_off = align_up_usize(header_hash_off + header_hash_slot, 8);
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
        if static_tls.as_ref().is_some_and(|t| t.has_raw_range) {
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

    let stolen_slice = stolen_plan
        .as_ref()
        .map(|p| p.bytes.as_slice())
        .unwrap_or(&[]);
    let stolen_fixups = stolen_plan
        .as_ref()
        .map(|p| p.fixups.as_slice())
        .unwrap_or(&[]);
    let hash_oep =
        use_v2 && opts.strip_meta && opts.runtime_integrity && parsed.entry_point_rva != 0;
    let cff_enabled = use_v2 && opts.strip_meta && stub_seed != 0;
    let touches_r11 = stolen_plan.as_ref().is_some_and(|p| {
        p.has_call
            || p.disasm
                .iter()
                .any(|s| s.to_ascii_lowercase().contains("r11"))
    });
    let dynamic_stolen_jump = hash_oep && !stolen_slice.is_empty() && !touches_r11;
    let stub_cfg = StubBuildConfig {
        stub_section_rva: stub_sec_va,
        stub_entry_rva,
        orig_oep_rva: parsed.entry_point_rva,
        desc_size: desc_size as i32,
        verify_header: use_v2 && opts.verify_sections,
        arx_cbc_params,
        alloc: StubRegAlloc::from_seed(stub_seed),
        stolen_oep_bytes: stolen_slice,
        stolen_rip_fixups: stolen_fixups,
    };
    let hardening = StubHardeningConfig {
        stub_seed,
        cff_enabled,
        hash_oep,
        post_xform: post_xform_plan.is_some(),
        dynamic_stolen_jump,
    };
    let (stub_code, stolen_off_in_stub) = build_x64_unpacker_stub_hardened(&stub_cfg, &hardening)?;
    let stub_code_size = stub_code.len() as u32;
    let stolen_stub_rva = stolen_off_in_stub
        .map(|o| stub_entry_rva.wrapping_add(o))
        .unwrap_or(0);
    let stolen_oep_len = stolen_slice.len() as u32;
    let stolen_resume_rva = if stolen_oep_len > 0 {
        parsed.entry_point_rva.wrapping_add(stolen_oep_len)
    } else {
        parsed.entry_point_rva
    };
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
        let init_off = align_up_usize(data_sec.len(), 8);
        data_sec.resize(init_off + 16, 0);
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

        if tls.has_raw_range {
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
        } else {
            write_u64_le(&mut data_sec, dir_off, 0);
            write_u64_le(&mut data_sec, dir_off + 8, 0);
        }
        write_u64_le(
            &mut data_sec,
            dir_off + 16,
            parsed.image_base.wrapping_add(u64::from(outer_tls_idx_rva)),
        );
        write_u64_le(&mut data_sec, dir_off + 24, 0);
        write_u32_le(&mut data_sec, dir_off + 32, tls.size_of_zero_fill);
        write_u32_le(&mut data_sec, dir_off + 36, tls.characteristics);

        if has_aslr {
            if tls.has_raw_range {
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
            } else {
                write_u32_le(&mut stub_sec, outer_reloc_off, data_sec_va);
                write_u32_le(&mut stub_sec, outer_reloc_off + 4, 12);
                write_u16_le(
                    &mut stub_sec,
                    outer_reloc_off + 8,
                    0xA000 | ((dir_off + 16) as u16),
                );
                write_u16_le(&mut stub_sec, outer_reloc_off + 10, 0);
            }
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

    let orig_hdr_rva = if !orig_hdr_comp.is_empty() {
        let orig_hdr_data_off = align_up_usize(data_sec.len(), 8);
        data_sec.resize(orig_hdr_data_off, 0);
        let rva = data_sec_va + orig_hdr_data_off as u32;
        data_sec.extend_from_slice(&orig_hdr_comp);
        rva
    } else {
        0
    };

    let ext_meta_rva = if !ext_meta_comp.is_empty() {
        let ext_off = align_up_usize(data_sec.len(), 8);
        data_sec.resize(ext_off, 0);
        let rva = data_sec_va + ext_off as u32;
        data_sec.extend_from_slice(&ext_meta_comp);
        rva
    } else {
        0
    };

    for (idx, (sec, blob)) in parsed.sections.iter().zip(comp_blobs.iter()).enumerate() {
        let comp_off = align_up_usize(data_sec.len(), 8);
        data_sec.resize(comp_off, 0);
        let comp_rva = if blob.payload.is_empty() {
            0
        } else {
            let rva = data_sec_va + comp_off as u32;
            data_sec.extend_from_slice(&blob.payload);
            rva
        };

        let prot_field = (blob.win_protect & SEC_PROT_MASK)
            | if blob.stored_raw { SEC_FLAG_STORED } else { 0 }
            | if blob.bcj_filtered { SEC_FLAG_BCJ } else { 0 }
            | if blob.bcj_jcc_filtered {
                SEC_FLAG_BCJ_JCC
            } else {
                0
            }
            | if blob.bcj_rip_filtered {
                SEC_FLAG_BCJ_RIP
            } else {
                0
            }
            | if blob.delta4_filtered {
                SEC_FLAG_DELTA4
            } else {
                0
            }
            | if blob.delta8_filtered {
                SEC_FLAG_DELTA8
            } else {
                0
            };
        let d_off = sec_table_off + idx * desc_size;
        write_u32_le(&mut stub_sec, d_off, sec.virtual_address);
        write_u32_le(&mut stub_sec, d_off + 4, blob.runtime_copy_len);
        write_u32_le(&mut stub_sec, d_off + 8, comp_rva);
        write_u32_le(&mut stub_sec, d_off + 12, blob.payload.len() as u32);
        write_u32_le(&mut stub_sec, d_off + 16, blob.runtime_vsize);
        write_u32_le(&mut stub_sec, d_off + 20, prot_field);
        write_u32_le(
            &mut stub_sec,
            d_off + 24,
            if opts.strip_meta { 0 } else { sec.raw_offset },
        );
        write_u32_le(
            &mut stub_sec,
            d_off + 28,
            if opts.strip_meta { 0 } else { sec.raw_size },
        );
        if use_v2 {
            write_u64_le(&mut stub_sec, d_off + 32, blob.sec_fnv64);
        }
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
    let mut flags = if opts.strip_meta { 0 } else { FLAG_STATIC_META };
    if effective_encrypt {
        flags |= FLAG_ENCRYPTED;
        match opts.cipher {
            StreamCipher::Arx => flags |= FLAG_ARX_STREAM,
            StreamCipher::ArxCbc => flags |= FLAG_ARX_CBC,
            StreamCipher::Lcg => {}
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
    match opts.level {
        CompressionLevel::Hc => flags |= FLAG_LZ4_HC,
        CompressionLevel::Max => flags |= FLAG_LZ4_HC | FLAG_LZ4_MAX,
        CompressionLevel::Fast => {}
    }
    if any_bcj {
        flags |= FLAG_BCJ_X64;
    }
    if any_bcj_jcc {
        flags |= FLAG_BCJ_JCC;
    }
    if any_bcj_rip {
        flags |= FLAG_BCJ_RIP;
    }
    if any_delta {
        flags |= FLAG_DELTA_FILTER;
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
    if opts.chain_keys {
        flags |= FLAG_CHAIN_KEYS;
    }
    if stolen_oep_len > 0 {
        flags |= FLAG_STOLEN_OEP;
    }
    if opts.verify_sections {
        flags |= FLAG_VERIFY_SECTIONS;
    }
    if hash_oep {
        flags |= FLAG_HASH_OEP;
    }
    if post_xform_plan.is_some() {
        flags |= FLAG_POST_XFORM;
    }

    let stored_oep_rva = if hash_oep {
        parsed.entry_point_rva
            ^ (runtime_fnv64 as u32)
            ^ ((runtime_fnv64 >> 32) as u32)
            ^ (stub_seed as u32)
    } else {
        parsed.entry_point_rva
    };

    let magic_bytes = if use_v2 { PACK_MAGIC_V2 } else { PACK_MAGIC };
    stub_sec[0..8].copy_from_slice(&magic_bytes);
    write_u32_le(&mut stub_sec, 8, flags);
    write_u32_le(&mut stub_sec, 12, parsed.sections.len() as u32);
    write_u32_le(&mut stub_sec, 16, stored_oep_rva);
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
    write_u32_le(
        &mut stub_sec,
        68,
        if opts.strip_meta {
            0
        } else {
            orig_hdr_len as u32
        },
    );
    write_u32_le(&mut stub_sec, 72, input.len() as u32);
    write_u32_le(
        &mut stub_sec,
        76,
        if opts.strip_meta { 0 } else { parsed.checksum },
    );
    if opts.strip_meta {
        stub_sec[80..112].fill(0);
    } else {
        stub_sec[80..112].copy_from_slice(&orig_blake3_bytes);
    }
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
    write_u64_le(&mut stub_sec, 152, stub_seed);

    let header_fnv64 = if use_v2 {
        write_u32_le(&mut stub_sec, 160, desc_size as u32);
        write_u32_le(&mut stub_sec, 164, stolen_oep_len);
        write_u32_le(&mut stub_sec, 168, stolen_stub_rva);
        write_u32_le(&mut stub_sec, 172, header_hash_off as u32);
        write_u32_le(&mut stub_sec, 176, parsed.data_dirs[DIR_DELAY_IMPORT].rva);
        write_u32_le(&mut stub_sec, 180, tls_callbacks_count as u32);
        if let Some((px_sec, _, px_rva, px_len, _)) = post_xform_plan {
            let meta = ((px_sec as u32) << 16) | ((px_len as u32) & 0xFFFF);
            write_u32_le(&mut stub_sec, 184, px_rva);
            write_u32_le(&mut stub_sec, 188, meta);
        } else {
            write_u64_le(&mut stub_sec, 184, 0);
        }
        let h = fnv1a_64_update(FNV64_OFFSET, &stub_sec[0..header_hash_off]);
        write_u64_le(&mut stub_sec, header_hash_off, h);
        h
    } else {
        0
    };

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
        DIR_DELAY_IMPORT,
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
    let stolen_oep_bytes_hex = stolen_plan.as_ref().map(|p| hex_encode(&p.bytes));
    let stolen_oep_disasm = stolen_plan
        .as_ref()
        .map(|p| p.disasm.clone())
        .unwrap_or_default();

    let report = PackReport {
        original_size: input.len(),
        packed_size: out.len(),
        ratio_pct,
        magic: String::from_utf8_lossy(&magic_bytes).into_owned(),
        is_dll,
        encrypted: effective_encrypt,
        cipher: effective_encrypt.then_some(opts.cipher),
        compression_level: opts.level,
        bcj_enabled: any_bcj,
        bcj_jcc_enabled: any_bcj_jcc,
        bcj_rip_enabled: any_bcj_rip,
        delta_enabled: any_delta,
        delta4_enabled: any_delta4,
        delta8_enabled: any_delta8,
        chain_keys: opts.chain_keys,
        strip_meta: opts.strip_meta,
        verify_sections: opts.verify_sections,
        header_fnv64,
        stub_seed,
        stolen_oep_len,
        stolen_stub_rva,
        stolen_resume_rva,
        stolen_oep_bytes_hex,
        stolen_oep_disasm,
        stolen_oep_relocated_fixups: stolen_fixups.len() as u32,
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
        tls_callbacks_count,
        delay_imports_count: delay_info.count,
        bound_imports_cleared,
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
    magic: [u8; 8],
    is_v2: bool,
    hdr_off: usize,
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
    stub_seed: u64,
    stolen_oep_len: u32,
    stolen_stub_rva: u32,
    header_hash_bytes: u32,
    header_fnv64: u64,
    tls_callbacks_count: u32,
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
        return Err("Truncated KIWIPK header".to_string());
    }
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&packed[hdr_off..hdr_off + 8]);
    let is_v2 = if magic == PACK_MAGIC_V2 {
        true
    } else if magic == PACK_MAGIC {
        false
    } else {
        return Err("Invalid KIWIPK01/KIWIPK02 magic bytes".to_string());
    };
    if is_v2 && hdr_off + PACK_HEADER_SIZE_V2 > packed.len() {
        return Err("Truncated KIWIPK02 header".to_string());
    }

    let flags = read_u32_le(packed, hdr_off + 8)?;
    let section_count = read_u32_le(packed, hdr_off + 12)?;
    let raw_oep_rva = read_u32_le(packed, hdr_off + 16)?;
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
        if (flags & FLAG_HAS_EXT_META) != 0 || hdr_off + PACK_HEADER_SIZE_V1 <= packed.len() {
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
    let stub_seed = if hdr_off + 160 <= packed.len() {
        read_u64_le(packed, hdr_off + 152).unwrap_or(0)
    } else {
        0
    };
    let orig_oep_rva = if (flags & FLAG_HASH_OEP) != 0 {
        raw_oep_rva ^ (runtime_fnv64 as u32) ^ ((runtime_fnv64 >> 32) as u32) ^ (stub_seed as u32)
    } else {
        raw_oep_rva
    };

    let (desc_size, stolen_oep_len, stolen_stub_rva, header_hash_bytes, tls_callbacks_count) =
        if is_v2 {
            let ds = read_u32_le(packed, hdr_off + 160)? as usize;
            if ds < DESC_SIZE as usize || ds > 128 {
                return Err(format!("Invalid KIWIPK02 descriptor size {ds}"));
            }
            (
                ds,
                read_u32_le(packed, hdr_off + 164)?,
                read_u32_le(packed, hdr_off + 168)?,
                read_u32_le(packed, hdr_off + 172)?,
                read_u32_le(packed, hdr_off + 180)?,
            )
        } else {
            (DESC_SIZE as usize, 0, 0, 0, 0)
        };

    let sec_table_off = pe
        .rva_to_offset(sec_table_rva, packed.len())
        .ok_or("Invalid section table RVA in KIWIPK header")?;
    let sec_table_bytes = (section_count as usize)
        .checked_mul(desc_size)
        .ok_or("Section table size overflow")?;
    if sec_table_off.saturating_add(sec_table_bytes) > packed.len() {
        return Err("Truncated packed section table".to_string());
    }

    let header_fnv64 = if is_v2 && header_hash_bytes > 0 {
        let hash_pos = hdr_off.saturating_add(header_hash_bytes as usize);
        if hash_pos + 8 > packed.len() {
            return Err("Truncated KIWIPK02 header FNV-1a64 trailer".to_string());
        }
        read_u64_le(packed, hash_pos)?
    } else {
        0
    };

    let mut records = Vec::with_capacity(section_count as usize);
    for i in 0..(section_count as usize) {
        let d = sec_table_off + i * desc_size;
        let raw_prot = read_u32_le(packed, d + 20)?;
        let sec_fnv64 = if desc_size >= DESC_SIZE_V2 as usize {
            read_u64_le(packed, d + 32)?
        } else {
            0
        };
        records.push(PackedSectionRecord {
            dest_rva: read_u32_le(packed, d)?,
            unpacked_size: read_u32_le(packed, d + 4)?,
            comp_rva: read_u32_le(packed, d + 8)?,
            comp_size: read_u32_le(packed, d + 12)?,
            virtual_size: read_u32_le(packed, d + 16)?,
            win_protect: raw_prot & SEC_PROT_MASK,
            stored_raw: (raw_prot & SEC_FLAG_STORED) != 0,
            bcj_filtered: (raw_prot & (SEC_FLAG_BCJ | SEC_FLAG_BCJ_JCC | SEC_FLAG_BCJ_RIP)) != 0,
            bcj_jcc_filtered: (raw_prot & (SEC_FLAG_BCJ_JCC | SEC_FLAG_BCJ_RIP)) != 0,
            bcj_rip_filtered: (raw_prot & SEC_FLAG_BCJ_RIP) != 0,
            delta4_filtered: (raw_prot & SEC_FLAG_DELTA4) != 0,
            delta8_filtered: (raw_prot & SEC_FLAG_DELTA8) != 0,
            sec_fnv64,
            orig_raw_offset: read_u32_le(packed, d + 24)?,
            orig_raw_size: read_u32_le(packed, d + 28)?,
        });
    }

    Ok((
        pe,
        ParsedPackMeta {
            magic,
            is_v2,
            hdr_off,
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
            stub_seed,
            stolen_oep_len,
            stolen_stub_rva,
            header_hash_bytes,
            header_fnv64,
            tls_callbacks_count,
            records,
        },
    ))
}

fn decode_cipher_from_flags(flags: u32) -> StreamCipher {
    if (flags & FLAG_ARX_CBC) != 0 {
        StreamCipher::ArxCbc
    } else if (flags & FLAG_ARX_STREAM) != 0 {
        StreamCipher::Arx
    } else {
        StreamCipher::Lcg
    }
}

fn preview_stolen_oep(
    pe: &ParsedPe64,
    packed: &[u8],
    meta: &ParsedPackMeta,
) -> (Option<String>, Vec<String>) {
    if meta.stolen_oep_len == 0 || meta.stolen_stub_rva == 0 {
        return (None, Vec::new());
    }
    let Some(off) = pe.rva_to_offset(meta.stolen_stub_rva, packed.len()) else {
        return (None, Vec::new());
    };
    let end = off.saturating_add(meta.stolen_oep_len as usize);
    if end > packed.len() {
        return (None, Vec::new());
    }
    let slice = &packed[off..end];
    let hex = hex_encode(slice);
    let disasm = pe_lens::disasm::disassemble_entry(
        slice,
        meta.stolen_stub_rva,
        meta.orig_image_base,
        true,
        12,
    )
    .into_iter()
    .map(|i| {
        if i.operands.is_empty() {
            i.mnemonic
        } else {
            format!("{} {}", i.mnemonic, i.operands)
        }
    })
    .collect();
    (Some(hex), disasm)
}

pub fn inspect_packed(packed: &[u8]) -> Result<PackInfo, String> {
    let (pe, meta) = parse_pack_meta(packed)?;
    let ratio_pct =
        ((packed.len() as f64 / f64::from(meta.orig_file_size.max(1))) * 1000.0).round() / 10.0;
    let encrypted = (meta.flags & FLAG_ENCRYPTED) != 0;
    let cipher = encrypted.then(|| decode_cipher_from_flags(meta.flags));
    let (stolen_oep_bytes_hex, stolen_oep_disasm) = preview_stolen_oep(&pe, packed, &meta);
    let stolen_resume_rva = if meta.stolen_oep_len > 0 {
        meta.orig_oep_rva.wrapping_add(meta.stolen_oep_len)
    } else {
        meta.orig_oep_rva
    };
    Ok(PackInfo {
        magic: String::from_utf8_lossy(&meta.magic).into_owned(),
        flags: meta.flags,
        is_dll: (meta.flags & FLAG_IS_DLL) != 0,
        encrypted,
        cipher,
        lz4_hc: (meta.flags & FLAG_LZ4_HC) != 0,
        lz4_max: (meta.flags & FLAG_LZ4_MAX) != 0,
        bcj_enabled: (meta.flags & (FLAG_BCJ_X64 | FLAG_BCJ_JCC | FLAG_BCJ_RIP)) != 0,
        bcj_jcc_enabled: (meta.flags & (FLAG_BCJ_JCC | FLAG_BCJ_RIP)) != 0,
        bcj_rip_enabled: (meta.flags & FLAG_BCJ_RIP) != 0,
        delta_enabled: (meta.flags & FLAG_DELTA_FILTER) != 0,
        chain_keys: (meta.flags & FLAG_CHAIN_KEYS) != 0,
        static_meta_present: (meta.flags & FLAG_STATIC_META) != 0,
        verify_sections: (meta.flags & FLAG_VERIFY_SECTIONS) != 0,
        header_fnv64: meta.header_fnv64,
        stub_seed: meta.stub_seed,
        stolen_oep_len: meta.stolen_oep_len,
        stolen_stub_rva: meta.stolen_stub_rva,
        stolen_resume_rva,
        stolen_oep_bytes_hex,
        stolen_oep_disasm,
        tls_callbacks_count: meta.tls_callbacks_count,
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

fn verify_header_fnv(packed: &[u8], meta: &ParsedPackMeta) -> Result<bool, String> {
    if !meta.is_v2 || meta.header_hash_bytes == 0 {
        return Ok(false);
    }
    let end = meta.hdr_off.saturating_add(meta.header_hash_bytes as usize);
    if end + 8 > packed.len() {
        return Err("Truncated KIWIPK02 header hash region".to_string());
    }
    let got = fnv1a_64_update(FNV64_OFFSET, &packed[meta.hdr_off..end]);
    if got != meta.header_fnv64 {
        return Err(format!(
            "Header+table FNV-1a64 integrity mismatch: expected 0x{:016x}, got 0x{:016x}",
            meta.header_fnv64, got
        ));
    }
    Ok(true)
}

fn decode_section_payload(
    pe: &ParsedPe64,
    packed: &[u8],
    meta: &ParsedPackMeta,
    idx: usize,
    rec: &PackedSectionRecord,
    prev_cum_fnv: u64,
) -> Result<Vec<u8>, String> {
    let encrypted = (meta.flags & FLAG_ENCRYPTED) != 0;
    let cipher = decode_cipher_from_flags(meta.flags);
    let chain_keys = (meta.flags & FLAG_CHAIN_KEYS) != 0;

    let off = pe
        .rva_to_offset(rec.comp_rva, packed.len())
        .ok_or_else(|| format!("Invalid section {idx} compressed RVA 0x{:x}", rec.comp_rva))?;
    let end = off.saturating_add(rec.comp_size as usize);
    if end > packed.len() {
        return Err(format!("Truncated compressed blob for section {idx}"));
    }
    let mut comp = packed[off..end].to_vec();
    if encrypted {
        let mut sec_key = section_stream_key(meta.stream_key, idx as u64);
        if chain_keys {
            sec_key ^= prev_cum_fnv;
        }
        apply_cipher_decrypt(&mut comp, sec_key, meta.stream_key, cipher);
    }
    let mut unpacked = if rec.stored_raw {
        if comp.len() != rec.unpacked_size as usize {
            return Err(format!("Stored section {idx} length mismatch"));
        }
        comp
    } else {
        lz4_decompress_block(&comp, rec.unpacked_size as usize)?
    };
    if rec.bcj_rip_filtered {
        bcj_x64_rip_decode(&mut unpacked);
    } else if rec.bcj_jcc_filtered {
        bcj_x64_jcc_decode(&mut unpacked);
    } else if rec.bcj_filtered {
        bcj_x64_decode(&mut unpacked);
    } else if rec.delta4_filtered {
        delta4_decode(&mut unpacked);
    } else if rec.delta8_filtered {
        delta8_decode(&mut unpacked);
    }
    Ok(unpacked)
}

pub fn verify_payload_integrity(packed: &[u8]) -> Result<PayloadVerifyReport, String> {
    let (pe, meta) = parse_pack_meta(packed)?;
    let header_fnv64_verified = verify_header_fnv(packed, &meta)?;
    let verify_sections = meta.is_v2 && (meta.flags & FLAG_VERIFY_SECTIONS) != 0;

    let mut check_fnv64 = FNV64_OFFSET;
    let mut sections_verified = 0usize;
    for (idx, rec) in meta.records.iter().enumerate() {
        if rec.comp_size == 0 || rec.unpacked_size == 0 {
            continue;
        }
        let unpacked = decode_section_payload(&pe, packed, &meta, idx, rec, check_fnv64)?;
        let sec_fnv = fnv1a_64_update(FNV64_OFFSET, &unpacked);
        if verify_sections && sec_fnv != rec.sec_fnv64 {
            return Err(format!(
                "Section {idx} FNV-1a64 integrity mismatch: expected 0x{:016x}, got 0x{:016x}",
                rec.sec_fnv64, sec_fnv
            ));
        }
        check_fnv64 = fnv1a_64_update(check_fnv64, &unpacked);
        sections_verified += 1;
    }

    let runtime_fnv64_verified = if (meta.flags & FLAG_RUNTIME_HASH) != 0 {
        if check_fnv64 != meta.runtime_fnv64 {
            return Err(format!(
                "Runtime FNV-1a64 integrity mismatch: expected 0x{:016x}, got 0x{:016x}",
                meta.runtime_fnv64, check_fnv64
            ));
        }
        true
    } else {
        false
    };

    if (meta.flags & FLAG_STOLEN_OEP) != 0 {
        if meta.stolen_oep_len == 0 || meta.stolen_stub_rva == 0 {
            return Err("Missing stolen OEP metadata in KIWIPK02 header".to_string());
        }
        let off = pe
            .rva_to_offset(meta.stolen_stub_rva, packed.len())
            .ok_or("Invalid stolen_stub_rva in KIWIPK02 header")?;
        if off.saturating_add(meta.stolen_oep_len as usize) > packed.len() {
            return Err("Truncated stolen OEP bytes in .kiwip1".to_string());
        }
    }

    Ok(PayloadVerifyReport {
        magic: String::from_utf8_lossy(&meta.magic).into_owned(),
        packed_size: packed.len(),
        sections_verified,
        header_fnv64_verified,
        runtime_fnv64_verified,
        per_section_fnv64_verified: verify_sections,
        static_meta_present: (meta.flags & FLAG_STATIC_META) != 0,
        integrity_verified: true,
    })
}

pub fn unpack_pe(packed: &[u8]) -> Result<(Vec<u8>, UnpackReport), String> {
    let (pe, meta) = parse_pack_meta(packed)?;
    if (meta.flags & FLAG_STATIC_META) == 0 {
        return Err(
            "Static round-trip metadata was stripped (--strip-meta); lossless static unpack is disabled for this binary"
                .to_string(),
        );
    }

    if meta.is_v2 && (meta.flags & FLAG_VERIFY_SECTIONS) != 0 {
        verify_header_fnv(packed, &meta)?;
    }

    let encrypted = (meta.flags & FLAG_ENCRYPTED) != 0;
    let cipher = decode_cipher_from_flags(meta.flags);
    let verify_sections = meta.is_v2 && (meta.flags & FLAG_VERIFY_SECTIONS) != 0;

    let hdr_data_off = pe
        .rva_to_offset(meta.orig_hdr_rva, packed.len())
        .ok_or("Invalid orig_headers_rva")?;
    let hdr_end = hdr_data_off
        .saturating_add(meta.orig_hdr_comp_size as usize)
        .min(packed.len());
    let mut hdr_comp = packed[hdr_data_off..hdr_end].to_vec();
    if encrypted {
        apply_cipher_decrypt(
            &mut hdr_comp,
            section_stream_key(meta.stream_key, 0xFFFF),
            meta.stream_key,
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
        let unpacked = decode_section_payload(&pe, packed, &meta, idx, rec, check_fnv64)?;
        if verify_sections {
            let sec_fnv = fnv1a_64_update(FNV64_OFFSET, &unpacked);
            if sec_fnv != rec.sec_fnv64 {
                return Err(format!(
                    "Section {idx} FNV-1a64 integrity mismatch: expected 0x{:016x}, got 0x{:016x}",
                    rec.sec_fnv64, sec_fnv
                ));
            }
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
            apply_cipher_decrypt(
                &mut ext_comp,
                section_stream_key(meta.stream_key, 0xFFFE),
                meta.stream_key,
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
