use pe_lens::{analyze_bytes, AnalyzeOptions};
use serde::{Deserialize, Serialize};

use crate::packer::inspect_packed;
use crate::pe::{
    ParsedPe64, DIR_BASERELOC, DIR_DELAY_IMPORT, DIR_EXCEPTION, DIR_EXPORT, DIR_IMPORT,
    DIR_RESOURCE, DIR_TLS,
};
use crate::{shannon_entropy, PackInfo};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffSection {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub perm: String,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryDiff {
    pub name: String,
    pub orig_rva: u32,
    pub orig_size: u32,
    pub packed_rva: u32,
    pub packed_size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeDiffReport {
    pub original_size: usize,
    pub packed_size: usize,
    pub delta_bytes: isize,
    pub ratio_pct: f64,
    pub orig_entropy: f64,
    pub packed_entropy: f64,
    pub orig_oep_rva: u32,
    pub packed_ep_rva: u32,
    pub orig_overlay_bytes: usize,
    pub packed_overlay_bytes: usize,
    pub orig_pe_lens_score: Option<u8>,
    pub orig_pe_lens_verdict: Option<String>,
    pub packed_pe_lens_score: Option<u8>,
    pub packed_pe_lens_verdict: Option<String>,
    pub orig_sections: Vec<DiffSection>,
    pub packed_sections: Vec<DiffSection>,
    pub directories: Vec<DirectoryDiff>,
    pub kiwi_meta: Option<PackInfo>,
}

fn summarize_sections(pe: &ParsedPe64, data: &[u8]) -> Vec<DiffSection> {
    pe.sections
        .iter()
        .map(|s| {
            let start = s.raw_offset as usize;
            let end = start.saturating_add(s.raw_size as usize).min(data.len());
            let ent = if start < end {
                shannon_entropy(&data[start..end])
            } else {
                0.0
            };
            DiffSection {
                name: s.name.clone(),
                virtual_address: s.virtual_address,
                virtual_size: s.virtual_size,
                raw_size: s.raw_size,
                perm: s.perm_string(),
                entropy: ent,
            }
        })
        .collect()
}

pub fn diff_pe_bytes(orig: &[u8], packed: &[u8]) -> Result<PeDiffReport, String> {
    let pe_orig = ParsedPe64::parse(orig)?;
    let pe_pack = ParsedPe64::parse(packed)?;

    let dir_list = [
        ("EXPORT", DIR_EXPORT),
        ("IMPORT", DIR_IMPORT),
        ("RESOURCE", DIR_RESOURCE),
        ("EXCEPTION", DIR_EXCEPTION),
        ("BASERELOC", DIR_BASERELOC),
        ("TLS", DIR_TLS),
        ("DELAY_IMPORT", DIR_DELAY_IMPORT),
    ];

    let directories = dir_list
        .iter()
        .map(|(name, idx)| DirectoryDiff {
            name: (*name).to_string(),
            orig_rva: pe_orig.data_dirs[*idx].rva,
            orig_size: pe_orig.data_dirs[*idx].size,
            packed_rva: pe_pack.data_dirs[*idx].rva,
            packed_size: pe_pack.data_dirs[*idx].size,
        })
        .collect();

    let (orig_pe_lens_score, orig_pe_lens_verdict) =
        match analyze_bytes("orig.exe", orig, &AnalyzeOptions::default()) {
            Ok(rep) => (Some(rep.triage.score), Some(rep.triage.verdict)),
            Err(_) => (None, None),
        };
    let (packed_pe_lens_score, packed_pe_lens_verdict) =
        match analyze_bytes("packed.exe", packed, &AnalyzeOptions::default()) {
            Ok(rep) => (Some(rep.triage.score), Some(rep.triage.verdict)),
            Err(_) => (None, None),
        };

    let ratio_pct = ((packed.len() as f64 / orig.len().max(1) as f64) * 1000.0).round() / 10.0;
    let orig_overlay_bytes = orig
        .len()
        .saturating_sub(pe_orig.max_section_raw_end(orig.len()));
    let packed_overlay_bytes = packed
        .len()
        .saturating_sub(pe_pack.max_section_raw_end(packed.len()));

    Ok(PeDiffReport {
        original_size: orig.len(),
        packed_size: packed.len(),
        delta_bytes: packed.len() as isize - orig.len() as isize,
        ratio_pct,
        orig_entropy: shannon_entropy(orig),
        packed_entropy: shannon_entropy(packed),
        orig_oep_rva: pe_orig.entry_point_rva,
        packed_ep_rva: pe_pack.entry_point_rva,
        orig_overlay_bytes,
        packed_overlay_bytes,
        orig_pe_lens_score,
        orig_pe_lens_verdict,
        packed_pe_lens_score,
        packed_pe_lens_verdict,
        orig_sections: summarize_sections(&pe_orig, orig),
        packed_sections: summarize_sections(&pe_pack, packed),
        directories,
        kiwi_meta: inspect_packed(packed).ok(),
    })
}
