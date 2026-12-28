#![forbid(unsafe_code)]

pub mod compress;
pub mod html_report;
pub mod packer;
pub mod pe;
pub mod stub;
pub mod x64_asm;

use serde::{Deserialize, Serialize};

pub const PACK_MAGIC: [u8; 8] = *b"KIWIPK01";
pub const FLAG_ENCRYPTED: u32 = 1 << 0;
pub const FLAG_STATIC_META: u32 = 1 << 1;

#[derive(Debug, Clone)]
pub struct PackOptions {
    pub encrypt: bool,
    pub seed: Option<u64>,
    pub allow_expansion: bool,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            encrypt: false,
            seed: None,
            allow_expansion: true,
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
    pub ratio_pct: f64,
    pub win_protect: u32,
    pub orig_entropy: f64,
    pub packed_entropy: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackReport {
    pub original_size: usize,
    pub packed_size: usize,
    pub ratio_pct: f64,
    pub encrypted: bool,
    pub stream_key: u64,
    pub original_oep_rva: u32,
    pub stub_entry_rva: u32,
    pub stub_code_size: u32,
    pub original_blake3: String,
    pub packed_blake3: String,
    pub packed_sha256: String,
    pub sections: Vec<SectionStat>,
    pub pe_lens_score: Option<u8>,
    pub pe_lens_verdict: Option<String>,
    pub checksum_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackInfo {
    pub magic: String,
    pub flags: u32,
    pub encrypted: bool,
    pub section_count: u32,
    pub orig_oep_rva: u32,
    pub stub_entry_rva: u32,
    pub stub_code_size: u32,
    pub orig_image_base: u64,
    pub orig_file_size: u32,
    pub packed_file_size: usize,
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
