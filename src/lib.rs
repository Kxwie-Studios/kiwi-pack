#![forbid(unsafe_code)]

pub mod batch;
pub mod bcj;
pub mod bench;
pub mod compress;
pub mod diff;
pub mod html_report;
pub mod packer;
pub mod pe;
pub mod resources;
pub mod server;
pub mod stub;
pub mod x64_asm;

use serde::{Deserialize, Serialize};

pub const PACK_MAGIC: [u8; 8] = *b"KIWIPK01";
pub const PACK_MAGIC_V2: [u8; 8] = *b"KIWIPK02";

pub const FLAG_ENCRYPTED: u32 = 1 << 0;
pub const FLAG_STATIC_META: u32 = 1 << 1;
pub const FLAG_HAS_EXT_META: u32 = 1 << 2;
pub const FLAG_KEEP_RESOURCES: u32 = 1 << 3;
pub const FLAG_OVERLAY_APPENDED: u32 = 1 << 4;
pub const FLAG_LZ4_HC: u32 = 1 << 5;
pub const FLAG_BCJ_X64: u32 = 1 << 6;
pub const FLAG_IS_DLL: u32 = 1 << 7;
pub const FLAG_RUNTIME_HASH: u32 = 1 << 8;
pub const FLAG_WIPE_PACKED: u32 = 1 << 9;
pub const FLAG_ARX_STREAM: u32 = 1 << 10;
pub const FLAG_BCJ_JCC: u32 = 1 << 11;
pub const FLAG_DELTA_FILTER: u32 = 1 << 12;
pub const FLAG_LZ4_MAX: u32 = 1 << 13;
pub const FLAG_ARX_CBC: u32 = 1 << 14;
pub const FLAG_CHAIN_KEYS: u32 = 1 << 15;
pub const FLAG_STOLEN_OEP: u32 = 1 << 16;
pub const FLAG_VERIFY_SECTIONS: u32 = 1 << 17;
pub const FLAG_HASH_OEP: u32 = 1 << 18;
pub const FLAG_POST_XFORM: u32 = 1 << 19;
pub const FLAG_BCJ_RIP: u32 = 1 << 20;

pub const SEC_FLAG_STORED: u32 = 0x8000_0000;
pub const SEC_FLAG_BCJ: u32 = 0x4000_0000;
pub const SEC_FLAG_BCJ_JCC: u32 = 0x2000_0000;
pub const SEC_FLAG_DELTA4: u32 = 0x1000_0000;
pub const SEC_FLAG_DELTA8: u32 = 0x0800_0000;
pub const SEC_FLAG_BCJ_RIP: u32 = 0x0400_0000;
pub const SEC_PROT_MASK: u32 = 0x00FF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionLevel {
    Fast,
    Hc,
    Max,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamCipher {
    Lcg,
    Arx,
    #[serde(rename = "arx-cbc")]
    ArxCbc,
}

pub type CipherKind = StreamCipher;

#[derive(Debug, Clone)]
pub struct PackOptions {
    pub encrypt: bool,
    pub cipher: StreamCipher,
    pub seed: Option<u64>,
    pub allow_expansion: bool,
    pub level: CompressionLevel,
    pub bcj: bool,
    pub delta: bool,
    pub keep_resources: bool,
    pub preserve_overlay: bool,
    pub runtime_integrity: bool,
    pub wipe_packed: bool,
    pub chain_keys: bool,
    pub strip_meta: bool,
    pub stolen_oep: bool,
    pub verify_sections: bool,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            encrypt: false,
            cipher: StreamCipher::Arx,
            seed: None,
            allow_expansion: true,
            level: CompressionLevel::Hc,
            bcj: true,
            delta: true,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: false,
            chain_keys: false,
            strip_meta: false,
            stolen_oep: false,
            verify_sections: false,
        }
    }
}

impl PackOptions {
    pub fn challenge_mode(seed: Option<u64>) -> Self {
        Self {
            encrypt: true,
            cipher: StreamCipher::ArxCbc,
            seed: Some(seed.unwrap_or(2026)),
            allow_expansion: true,
            level: CompressionLevel::Max,
            bcj: true,
            delta: true,
            keep_resources: true,
            preserve_overlay: true,
            runtime_integrity: true,
            wipe_packed: true,
            chain_keys: true,
            strip_meta: true,
            stolen_oep: true,
            verify_sections: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionStat {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub compressed_size: u32,
    pub stored_raw: bool,
    #[serde(default)]
    pub bcj_filtered: bool,
    #[serde(default)]
    pub bcj_jcc_filtered: bool,
    #[serde(default)]
    pub bcj_rip_filtered: bool,
    #[serde(default)]
    pub delta4_filtered: bool,
    #[serde(default)]
    pub delta8_filtered: bool,
    #[serde(default)]
    pub sec_fnv64: u64,
    pub ratio_pct: f64,
    pub win_protect: u32,
    pub orig_entropy: f64,
    pub packed_entropy: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputSectionLayout {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub perm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackReport {
    pub original_size: usize,
    pub packed_size: usize,
    pub ratio_pct: f64,
    #[serde(default)]
    pub magic: String,
    #[serde(default)]
    pub is_dll: bool,
    pub encrypted: bool,
    #[serde(default)]
    pub cipher: Option<StreamCipher>,
    pub compression_level: CompressionLevel,
    #[serde(default)]
    pub bcj_enabled: bool,
    #[serde(default)]
    pub bcj_jcc_enabled: bool,
    #[serde(default)]
    pub bcj_rip_enabled: bool,
    #[serde(default)]
    pub delta_enabled: bool,
    #[serde(default)]
    pub delta4_enabled: bool,
    #[serde(default)]
    pub delta8_enabled: bool,
    #[serde(default)]
    pub chain_keys: bool,
    #[serde(default)]
    pub strip_meta: bool,
    #[serde(default)]
    pub verify_sections: bool,
    #[serde(default)]
    pub header_fnv64: u64,
    #[serde(default)]
    pub stub_seed: u64,
    #[serde(default)]
    pub stolen_oep_len: u32,
    #[serde(default)]
    pub stolen_stub_rva: u32,
    #[serde(default)]
    pub stolen_resume_rva: u32,
    #[serde(default)]
    pub stolen_oep_bytes_hex: Option<String>,
    #[serde(default)]
    pub stolen_oep_disasm: Vec<String>,
    #[serde(default)]
    pub stolen_oep_relocated_fixups: u32,
    #[serde(default)]
    pub runtime_integrity: bool,
    #[serde(default)]
    pub runtime_fnv64: u64,
    #[serde(default)]
    pub wipe_packed: bool,
    pub stream_key: u64,
    pub original_oep_rva: u32,
    pub stub_entry_rva: u32,
    pub stub_code_size: u32,
    pub original_blake3: String,
    pub packed_blake3: String,
    pub packed_sha256: String,
    pub aslr_enabled: bool,
    pub resources_preserved: bool,
    pub resource_bytes: usize,
    pub static_tls_bridged: bool,
    #[serde(default)]
    pub tls_callbacks_count: usize,
    #[serde(default)]
    pub delay_imports_count: usize,
    #[serde(default)]
    pub bound_imports_cleared: bool,
    pub overlay_preserved: bool,
    pub overlay_bytes: usize,
    pub sections: Vec<SectionStat>,
    pub output_sections: Vec<OutputSectionLayout>,
    pub pe_lens_score: Option<u8>,
    pub pe_lens_verdict: Option<String>,
    pub checksum_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackInfo {
    pub magic: String,
    pub flags: u32,
    #[serde(default)]
    pub is_dll: bool,
    pub encrypted: bool,
    #[serde(default)]
    pub cipher: Option<StreamCipher>,
    pub lz4_hc: bool,
    #[serde(default)]
    pub lz4_max: bool,
    #[serde(default)]
    pub bcj_enabled: bool,
    #[serde(default)]
    pub bcj_jcc_enabled: bool,
    #[serde(default)]
    pub bcj_rip_enabled: bool,
    #[serde(default)]
    pub delta_enabled: bool,
    #[serde(default)]
    pub chain_keys: bool,
    #[serde(default)]
    pub static_meta_present: bool,
    #[serde(default)]
    pub verify_sections: bool,
    #[serde(default)]
    pub header_fnv64: u64,
    #[serde(default)]
    pub stub_seed: u64,
    #[serde(default)]
    pub stolen_oep_len: u32,
    #[serde(default)]
    pub stolen_stub_rva: u32,
    #[serde(default)]
    pub stolen_resume_rva: u32,
    #[serde(default)]
    pub stolen_oep_bytes_hex: Option<String>,
    #[serde(default)]
    pub stolen_oep_disasm: Vec<String>,
    #[serde(default)]
    pub tls_callbacks_count: u32,
    #[serde(default)]
    pub runtime_integrity: bool,
    #[serde(default)]
    pub runtime_fnv64: u64,
    #[serde(default)]
    pub wipe_packed: bool,
    pub resources_preserved: bool,
    pub overlay_appended: bool,
    pub section_count: u32,
    pub orig_oep_rva: u32,
    pub stub_entry_rva: u32,
    pub stub_code_size: u32,
    pub orig_image_base: u64,
    pub orig_file_size: u32,
    pub packed_file_size: usize,
    pub overlay_size: u32,
    pub ratio_pct: f64,
    pub orig_blake3: String,
    pub sections: Vec<PackedSectionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackedSectionRecord {
    pub dest_rva: u32,
    pub unpacked_size: u32,
    pub comp_rva: u32,
    pub comp_size: u32,
    pub virtual_size: u32,
    pub win_protect: u32,
    pub stored_raw: bool,
    #[serde(default)]
    pub bcj_filtered: bool,
    #[serde(default)]
    pub bcj_jcc_filtered: bool,
    #[serde(default)]
    pub bcj_rip_filtered: bool,
    #[serde(default)]
    pub delta4_filtered: bool,
    #[serde(default)]
    pub delta8_filtered: bool,
    #[serde(default)]
    pub sec_fnv64: u64,
    pub orig_raw_offset: u32,
    pub orig_raw_size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpackReport {
    pub packed_size: usize,
    pub restored_size: usize,
    pub blake3: String,
    pub integrity_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadVerifyReport {
    pub magic: String,
    pub packed_size: usize,
    pub sections_verified: usize,
    pub header_fnv64_verified: bool,
    pub runtime_fnv64_verified: bool,
    pub per_section_fnv64_verified: bool,
    pub static_meta_present: bool,
    pub integrity_verified: bool,
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}
