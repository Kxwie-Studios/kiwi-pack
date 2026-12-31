use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::batch::summarize_codecs;
use crate::packer::{pack_pe, verify_packed, verify_payload_integrity};
use crate::{shannon_entropy, CompressionLevel, PackOptions, StreamCipher};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchEntry {
    pub preset: String,
    pub level: CompressionLevel,
    pub bcj: bool,
    pub bcj_jcc_used: bool,
    #[serde(default)]
    pub delta_used: bool,
    #[serde(default)]
    pub delta4_used: bool,
    #[serde(default)]
    pub delta8_used: bool,
    pub cipher: Option<StreamCipher>,
    #[serde(default)]
    pub chain_keys: bool,
    #[serde(default)]
    pub strip_meta: bool,
    #[serde(default)]
    pub stolen_oep_len: u32,
    #[serde(default)]
    pub verify_sections: bool,
    pub wipe_packed: bool,
    pub runtime_integrity: bool,
    #[serde(default)]
    pub codecs: Vec<String>,
    pub packed_size: usize,
    pub delta_bytes: isize,
    pub ratio_pct: f64,
    pub pack_ms: f64,
    pub verify_ms: f64,
    pub stub_code_size: u32,
    pub entropy: f64,
    pub pe_lens_score: Option<u8>,
    pub pe_lens_verdict: Option<String>,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub input_size: usize,
    pub is_dll: bool,
    pub orig_entropy: f64,
    pub best_preset: String,
    pub best_size: usize,
    pub best_ratio_pct: f64,
    pub entries: Vec<BenchEntry>,
}

pub fn bench_pe(input: &[u8]) -> Result<BenchReport, String> {
    let presets: [(&str, PackOptions); 6] = [
        (
            "fast",
            PackOptions {
                encrypt: false,
                cipher: StreamCipher::Arx,
                seed: None,
                allow_expansion: true,
                level: CompressionLevel::Fast,
                bcj: false,
                delta: false,
                keep_resources: true,
                preserve_overlay: true,
                runtime_integrity: true,
                wipe_packed: false,
                chain_keys: false,
                strip_meta: false,
                stolen_oep: false,
                verify_sections: false,
            },
        ),
        (
            "hc",
            PackOptions {
                encrypt: false,
                cipher: StreamCipher::Arx,
                seed: None,
                allow_expansion: true,
                level: CompressionLevel::Hc,
                bcj: false,
                delta: false,
                keep_resources: true,
                preserve_overlay: true,
                runtime_integrity: true,
                wipe_packed: false,
                chain_keys: false,
                strip_meta: false,
                stolen_oep: false,
                verify_sections: false,
            },
        ),
        (
            "max",
            PackOptions {
                encrypt: false,
                cipher: StreamCipher::Arx,
                seed: None,
                allow_expansion: true,
                level: CompressionLevel::Max,
                bcj: false,
                delta: false,
                keep_resources: true,
                preserve_overlay: true,
                runtime_integrity: true,
                wipe_packed: false,
                chain_keys: false,
                strip_meta: false,
                stolen_oep: false,
                verify_sections: false,
            },
        ),
        (
            "hc+bcj+delta",
            PackOptions {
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
            },
        ),
        (
            "max+bcj+delta+arx-cbc",
            PackOptions {
                encrypt: true,
                cipher: StreamCipher::ArxCbc,
                seed: Some(0x2026_1337),
                allow_expansion: true,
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
        ),
        ("challenge", PackOptions::challenge_mode(Some(2026))),
    ];

    let mut entries = Vec::with_capacity(presets.len());
    let mut is_dll = false;
    let orig_entropy = shannon_entropy(input);

    for (name, opts) in presets {
        let t0 = Instant::now();
        let (packed, rep) = pack_pe(input, &opts)?;
        let pack_ms = (t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0;
        is_dll = rep.is_dll;

        let t1 = Instant::now();
        let verified = if opts.strip_meta {
            verify_payload_integrity(&packed)
                .map(|r| r.integrity_verified)
                .unwrap_or(false)
        } else {
            verify_packed(&packed)
                .map(|r| r.integrity_verified)
                .unwrap_or(false)
        };
        let verify_ms = (t1.elapsed().as_secs_f64() * 10000.0).round() / 10.0;

        let delta_bytes = packed.len() as isize - input.len() as isize;
        let codecs = summarize_codecs(&rep);
        entries.push(BenchEntry {
            preset: name.to_string(),
            level: opts.level,
            bcj: opts.bcj,
            bcj_jcc_used: rep.bcj_jcc_enabled,
            delta_used: rep.delta_enabled,
            delta4_used: rep.delta4_enabled,
            delta8_used: rep.delta8_enabled,
            cipher: rep.cipher,
            chain_keys: rep.chain_keys,
            strip_meta: rep.strip_meta,
            stolen_oep_len: rep.stolen_oep_len,
            verify_sections: rep.verify_sections,
            wipe_packed: rep.wipe_packed,
            runtime_integrity: rep.runtime_integrity,
            codecs,
            packed_size: packed.len(),
            delta_bytes,
            ratio_pct: rep.ratio_pct,
            pack_ms,
            verify_ms,
            stub_code_size: rep.stub_code_size,
            entropy: shannon_entropy(&packed),
            pe_lens_score: rep.pe_lens_score,
            pe_lens_verdict: rep.pe_lens_verdict,
            verified,
        });
    }

    let best = entries
        .iter()
        .min_by_key(|e| e.packed_size)
        .ok_or("No benchmark entries produced")?;

    Ok(BenchReport {
        input_size: input.len(),
        is_dll,
        orig_entropy,
        best_preset: best.preset.clone(),
        best_size: best.packed_size,
        best_ratio_pct: best.ratio_pct,
        entries,
    })
}
