use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::packer::{pack_pe, verify_packed, verify_payload_integrity};
use crate::{CompressionLevel, PackOptions, PackReport, StreamCipher};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchItemReport {
    pub file: String,
    pub output: Option<String>,
    pub status: String,
    pub is_dll: bool,
    pub orig_size: usize,
    pub packed_size: usize,
    pub ratio_pct: f64,
    pub codecs: Vec<String>,
    pub pack_ms: f64,
    pub verify_ms: f64,
    pub verified: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchReport {
    pub input_dir: String,
    pub output_dir: String,
    pub preset: String,
    pub total_files: usize,
    pub packed_files: usize,
    pub skipped_files: usize,
    pub failed_files: usize,
    pub total_orig_bytes: usize,
    pub total_packed_bytes: usize,
    pub total_ratio_pct: f64,
    pub total_pack_ms: f64,
    pub total_verify_ms: f64,
    pub items: Vec<BatchItemReport>,
}

pub fn preset_options(name: &str, seed_override: Option<u64>) -> Result<PackOptions, String> {
    let mut opts = match name {
        "fast" => PackOptions {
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
        "hc" => PackOptions {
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
        "max" => PackOptions {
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
        "hc+bcj+delta" | "default" => PackOptions {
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
        "max+bcj+delta" => PackOptions {
            encrypt: false,
            cipher: StreamCipher::Arx,
            seed: None,
            allow_expansion: true,
            level: CompressionLevel::Max,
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
        "max+bcj+delta+arx-cbc" => PackOptions {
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
        "challenge" => PackOptions::challenge_mode(Some(2026)),
        other => {
            return Err(format!(
                "Unknown batch preset '{other}' (expected fast, hc, max, hc+bcj+delta, max+bcj+delta, max+bcj+delta+arx-cbc, or challenge)"
            ));
        }
    };
    if let Some(s) = seed_override {
        opts.seed = Some(s);
    }
    Ok(opts)
}

pub fn summarize_codecs(report: &PackReport) -> Vec<String> {
    let mut codecs = Vec::new();
    let mut push_unique = |label: &str| {
        if !codecs.iter().any(|c: &String| c == label) {
            codecs.push(label.to_string());
        }
    };
    for sec in &report.sections {
        if sec.raw_size == 0 {
            continue;
        }
        if sec.stored_raw {
            push_unique("Stored");
        } else if sec.bcj_rip_filtered {
            push_unique("BCJ+RIP");
        } else if sec.bcj_jcc_filtered {
            push_unique("BCJ+Jcc");
        } else if sec.bcj_filtered {
            push_unique("BCJ");
        } else if sec.delta4_filtered {
            push_unique("Delta4");
        } else if sec.delta8_filtered {
            push_unique("Delta8");
        } else {
            push_unique("LZ4");
        }
    }
    if codecs.is_empty() {
        codecs.push("LZ4".to_string());
    }
    codecs
}

fn collect_pe_candidates(
    dir: &Path,
    recursive: bool,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed reading directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Directory entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            if recursive {
                collect_pe_candidates(&path, true, out)?;
            }
        } else if path.is_file() {
            let is_pe_ext = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("dll"));
            if is_pe_ext {
                out.push(path);
            }
        }
    }
    Ok(())
}

pub fn batch_pack_dir(
    input_dir: &Path,
    output_dir: &Path,
    preset: &str,
    seed_override: Option<u64>,
    recursive: bool,
) -> Result<BatchReport, String> {
    if !input_dir.is_dir() {
        return Err(format!(
            "Input path is not a directory: {}",
            input_dir.display()
        ));
    }
    let opts = preset_options(preset, seed_override)?;
    fs::create_dir_all(output_dir).map_err(|e| {
        format!(
            "Failed creating output directory {}: {e}",
            output_dir.display()
        )
    })?;

    let mut files = Vec::new();
    collect_pe_candidates(input_dir, recursive, &mut files)?;
    files.sort();

    let mut items = Vec::with_capacity(files.len());
    let mut packed_files = 0usize;
    let mut skipped_files = 0usize;
    let mut failed_files = 0usize;
    let mut total_orig_bytes = 0usize;
    let mut total_packed_bytes = 0usize;
    let mut total_pack_ms = 0.0f64;
    let mut total_verify_ms = 0.0f64;

    for src_path in &files {
        let rel = src_path
            .strip_prefix(input_dir)
            .unwrap_or(src_path.as_path());
        let rel_str = rel.to_string_lossy().into_owned();
        let bytes = match fs::read(src_path) {
            Ok(b) => b,
            Err(e) => {
                failed_files += 1;
                items.push(BatchItemReport {
                    file: rel_str,
                    output: None,
                    status: "error".to_string(),
                    is_dll: false,
                    orig_size: 0,
                    packed_size: 0,
                    ratio_pct: 100.0,
                    codecs: Vec::new(),
                    pack_ms: 0.0,
                    verify_ms: 0.0,
                    verified: false,
                    error: Some(format!("Read error: {e}")),
                });
                continue;
            }
        };

        let t0 = Instant::now();
        match pack_pe(&bytes, &opts) {
            Ok((packed, rep)) => {
                let pack_ms = (t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0;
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

                let dst_path = output_dir.join(rel);
                if let Some(parent) = dst_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(e) = fs::write(&dst_path, &packed) {
                    failed_files += 1;
                    items.push(BatchItemReport {
                        file: rel_str,
                        output: None,
                        status: "error".to_string(),
                        is_dll: rep.is_dll,
                        orig_size: bytes.len(),
                        packed_size: packed.len(),
                        ratio_pct: rep.ratio_pct,
                        codecs: summarize_codecs(&rep),
                        pack_ms,
                        verify_ms,
                        verified,
                        error: Some(format!("Write error: {e}")),
                    });
                    continue;
                }

                packed_files += 1;
                total_orig_bytes += bytes.len();
                total_packed_bytes += packed.len();
                total_pack_ms += pack_ms;
                total_verify_ms += verify_ms;

                items.push(BatchItemReport {
                    file: rel_str,
                    output: Some(dst_path.to_string_lossy().into_owned()),
                    status: if verified { "ok" } else { "verify_failed" }.to_string(),
                    is_dll: rep.is_dll,
                    orig_size: bytes.len(),
                    packed_size: packed.len(),
                    ratio_pct: rep.ratio_pct,
                    codecs: summarize_codecs(&rep),
                    pack_ms,
                    verify_ms,
                    verified,
                    error: if verified {
                        None
                    } else {
                        Some("Post-pack verification failed".to_string())
                    },
                });
            }
            Err(err) => {
                let is_skip = err.contains("already packed")
                    || err.contains("Not a PE32+")
                    || err.contains("Unsupported machine")
                    || err.contains(".NET CLR");
                if is_skip {
                    skipped_files += 1;
                } else {
                    failed_files += 1;
                }
                items.push(BatchItemReport {
                    file: rel_str,
                    output: None,
                    status: if is_skip { "skipped" } else { "error" }.to_string(),
                    is_dll: false,
                    orig_size: bytes.len(),
                    packed_size: 0,
                    ratio_pct: 100.0,
                    codecs: Vec::new(),
                    pack_ms: 0.0,
                    verify_ms: 0.0,
                    verified: false,
                    error: Some(err),
                });
            }
        }
    }

    let total_ratio_pct = if total_orig_bytes == 0 {
        100.0
    } else {
        ((total_packed_bytes as f64 / total_orig_bytes as f64) * 1000.0).round() / 10.0
    };

    Ok(BatchReport {
        input_dir: input_dir.to_string_lossy().into_owned(),
        output_dir: output_dir.to_string_lossy().into_owned(),
        preset: preset.to_string(),
        total_files: files.len(),
        packed_files,
        skipped_files,
        failed_files,
        total_orig_bytes,
        total_packed_bytes,
        total_ratio_pct,
        total_pack_ms: (total_pack_ms * 10.0).round() / 10.0,
        total_verify_ms: (total_verify_ms * 10.0).round() / 10.0,
        items,
    })
}
