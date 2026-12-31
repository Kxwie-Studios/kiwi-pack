use crate::{CompressionLevel, PackReport, StreamCipher};

fn perm_label(win_protect: u32) -> &'static str {
    match win_protect {
        0x20 => "R-X",
        0x10 => "--X",
        0x02 => "R--",
        0x04 => "RW-",
        0x40 => "RWX",
        _ => "R--",
    }
}

fn perm_color(perm: &str) -> &'static str {
    match perm {
        "R-X" | "--X" => "#4c8bf5",
        "RW-" => "#62b88f",
        "R--" => "#7b8598",
        "RWX" => "#e06c75",
        _ => "#7b8598",
    }
}

fn build_svg_layout(report: &PackReport) -> String {
    let max_va = report
        .output_sections
        .iter()
        .map(|s| s.virtual_address.saturating_add(s.virtual_size.max(0x1000)))
        .max()
        .unwrap_or(0x10000)
        .max(1);

    let track_x = 76.0f64;
    let track_w = 884.0f64;
    let mut rects = String::new();

    for s in &report.sections {
        let x = track_x + (f64::from(s.virtual_address) / f64::from(max_va)) * track_w;
        let w = ((f64::from(s.virtual_size.max(0x1000)) / f64::from(max_va)) * track_w).max(3.0);
        let prot = perm_label(s.win_protect);
        let col = perm_color(prot);
        rects.push_str(&format!(
            "<rect x=\"{x:.1}\" y=\"18\" width=\"{w:.1}\" height=\"16\" fill=\"{col}\" fill-opacity=\"0.82\" stroke=\"#111317\" stroke-width=\"1\"><title>{} 0x{:08x} ({} B, {})</title></rect>",
            esc(&s.name),
            s.virtual_address,
            s.virtual_size,
            prot
        ));
        if w >= 42.0 {
            rects.push_str(&format!(
                "<text x=\"{:.1}\" y=\"30\" fill=\"#0d1015\" font-family=\"Consolas,monospace\" font-size=\"10\" font-weight=\"600\">{}</text>",
                x + 4.0,
                esc(&s.name)
            ));
        }
    }

    for s in &report.output_sections {
        let x = track_x + (f64::from(s.virtual_address) / f64::from(max_va)) * track_w;
        let w = ((f64::from(s.virtual_size.max(0x1000)) / f64::from(max_va)) * track_w).max(3.0);
        let col = perm_color(&s.perm);
        rects.push_str(&format!(
            "<rect x=\"{x:.1}\" y=\"44\" width=\"{w:.1}\" height=\"16\" fill=\"{col}\" fill-opacity=\"0.82\" stroke=\"#111317\" stroke-width=\"1\"><title>{} 0x{:08x} ({} B, {})</title></rect>",
            esc(&s.name),
            s.virtual_address,
            s.virtual_size,
            esc(&s.perm)
        ));
        if w >= 46.0 {
            rects.push_str(&format!(
                "<text x=\"{:.1}\" y=\"56\" fill=\"#0d1015\" font-family=\"Consolas,monospace\" font-size=\"10\" font-weight=\"600\">{}</text>",
                x + 4.0,
                esc(&s.name)
            ));
        }
    }

    let mut ticks = String::new();
    for step in 0..=4 {
        let frac = step as f64 / 4.0;
        let x = track_x + frac * track_w;
        let va = (f64::from(max_va) * frac) as u32;
        let anchor = if step == 0 {
            "start"
        } else if step == 4 {
            "end"
        } else {
            "middle"
        };
        ticks.push_str(&format!(
            "<line x1=\"{x:.1}\" y1=\"64\" x2=\"{x:.1}\" y2=\"69\" stroke=\"#313847\" stroke-width=\"1\"/>\
             <text x=\"{x:.1}\" y=\"80\" text-anchor=\"{anchor}\" fill=\"#636d80\" font-family=\"Consolas,monospace\" font-size=\"10\">0x{va:x}</text>"
        ));
    }

    format!(
        "<svg viewBox=\"0 0 980 86\" width=\"100%\" height=\"86\" xmlns=\"http://www.w3.org/2000/svg\">\
         <text x=\"6\" y=\"30\" fill=\"#929cae\" font-family=\"Consolas,monospace\" font-size=\"11\">Original</text>\
         <rect x=\"{track_x}\" y=\"18\" width=\"{track_w}\" height=\"16\" fill=\"#111317\" stroke=\"#252a35\" stroke-width=\"1\"/>\
         <text x=\"6\" y=\"56\" fill=\"#929cae\" font-family=\"Consolas,monospace\" font-size=\"11\">Packed</text>\
         <rect x=\"{track_x}\" y=\"44\" width=\"{track_w}\" height=\"16\" fill=\"#111317\" stroke=\"#252a35\" stroke-width=\"1\"/>\
         {rects}{ticks}</svg>"
    )
}

pub fn render_pack_report_html(input_name: &str, report: &PackReport) -> String {
    let algo = match report.compression_level {
        CompressionLevel::Max => "LZ4-Max",
        CompressionLevel::Hc => "LZ4-HC",
        CompressionLevel::Fast => "LZ4-Fast",
    };

    let mut rows = String::new();
    for s in &report.sections {
        let prot = perm_label(s.win_protect);
        let (method, badge_cls) = if s.stored_raw {
            ("Stored".to_string(), "b-stored")
        } else if s.bcj_jcc_filtered {
            (format!("{algo}+BCJ+Jcc"), "b-bcj")
        } else if s.bcj_filtered {
            (format!("{algo}+BCJ"), "b-bcj")
        } else if s.delta4_filtered {
            (format!("{algo}+Delta4"), "b-delta")
        } else if s.delta8_filtered {
            (format!("{algo}+Delta8"), "b-delta")
        } else {
            (algo.to_string(), "b-lz4")
        };
        rows.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td class=\"mono dim\">0x{:08x}</td><td class=\"num\">{} B</td><td class=\"num\">{} B</td><td><span class=\"badge {badge_cls}\">{}</span></td><td class=\"num\">{:.1}%</td><td class=\"mono\" style=\"color:{}\">{}</td><td class=\"num dim\">{:.2} &rarr; {:.2}</td></tr>",
            esc(&s.name),
            s.virtual_address,
            s.raw_size,
            s.compressed_size,
            esc(&method),
            s.ratio_pct,
            perm_color(prot),
            prot,
            s.orig_entropy,
            s.packed_entropy
        ));
    }

    let mut flags: Vec<&str> = vec![
        if report.magic.is_empty() {
            "KIWIPK01"
        } else {
            report.magic.as_str()
        },
        if report.is_dll {
            "PE32+ DLL"
        } else {
            "PE32+ EXE"
        },
        algo,
        "W^X",
    ];
    if report.bcj_jcc_enabled {
        flags.push("BCJ+Jcc");
    } else if report.bcj_enabled {
        flags.push("BCJ-x64");
    }
    if report.delta4_enabled {
        flags.push("Delta4");
    }
    if report.delta8_enabled {
        flags.push("Delta8");
    }
    if report.encrypted {
        match report.cipher {
            Some(StreamCipher::Lcg) => flags.push("LCG-XOR"),
            Some(StreamCipher::ArxCbc) => flags.push("ARX-CBC"),
            _ => flags.push("SplitMix64-ARX"),
        }
    }
    if report.chain_keys {
        flags.push("Chain-Keys");
    }
    if report.verify_sections {
        flags.push("Per-Sec-FNV64");
    } else if report.runtime_integrity {
        flags.push("FNV1a-64");
    }
    if report.wipe_packed {
        flags.push("Wipe-.kiwipd");
    }
    if report.stolen_oep_len > 0 {
        flags.push("Stolen-OEP");
    }
    if report.strip_meta {
        flags.push("Strip-Meta");
    }
    if report.aslr_enabled {
        flags.push("ASLR");
    }
    if report.static_tls_bridged {
        flags.push("Static-TLS");
    }
    if report.resources_preserved {
        flags.push(".kiwipr");
    }
    if report.overlay_preserved {
        flags.push("Overlay");
    }

    let triage_val = match (&report.pe_lens_score, &report.pe_lens_verdict) {
        (Some(score), Some(verdict)) => format!("{score}/100 ({})", esc(verdict)),
        _ => "N/A".to_string(),
    };

    let stolen_block = if report.stolen_oep_len > 0 {
        let hex = report.stolen_oep_bytes_hex.as_deref().unwrap_or("");
        let dis = if report.stolen_oep_disasm.is_empty() {
            "n/a".to_string()
        } else {
            report.stolen_oep_disasm.join(" ; ")
        };
        format!(
            "<div class=\"sec-hdr\"><span>Stolen OEP Prologue Relocation</span><span>{} B relocated to 0x{:08x} &rarr; resumes at 0x{:08x}</span></div>\
             <div class=\"stolen-box\"><div><span class=\"mk\">Bytes</span>{}</div><div><span class=\"mk\">Insn</span>{}</div></div>",
            report.stolen_oep_len,
            report.stolen_stub_rva,
            report.stolen_resume_rva,
            esc(hex),
            esc(&dis)
        )
    } else {
        String::new()
    };

    let delta = report.packed_size as isize - report.original_size as isize;
    let sec_names = report
        .output_sections
        .iter()
        .map(|s| s.name.as_str())
        .collect::<Vec<_>>()
        .join(" / ");
    let svg = build_svg_layout(report);

    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/><title>kiwi-pack · {}</title><style>
:root{{--bg:#111317;--panel:#15181e;--surface:#1a1e26;--line:#252a35;--ink:#d8dde7;--ink2:#929cae;--ink3:#636d80;--accent:#4c8bf5;--good:#62b88f;--warn:#d19a66;--mono:'JetBrains Mono',Consolas,monospace;--sans:'Segoe UI',Inter,-apple-system,sans-serif}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:12px;line-height:1.45;padding:24px}}
.wrap{{max-width:1040px;margin:0 auto;border:1px solid var(--line);background:var(--panel)}}
.bar{{display:flex;justify-content:space-between;align-items:center;padding:8px 12px;background:var(--surface);border-bottom:1px solid var(--line);font-family:var(--mono);font-size:11.5px;gap:12px;flex-wrap:wrap}}
.bar strong{{color:var(--ink);font-weight:600}}.dim{{color:var(--ink2)}}.muted{{color:var(--ink3)}}.good{{color:var(--good)}}
.meta-tbl{{width:100%;border-collapse:collapse;border-bottom:1px solid var(--line)}}
.meta-tbl td{{padding:6px 12px;border-right:1px solid var(--line);border-bottom:1px solid var(--line);font-family:var(--mono);font-size:11px;white-space:nowrap}}
.meta-tbl td:last-child{{border-right:none}}.meta-tbl tr:last-child td{{border-bottom:none}}
.mk{{color:var(--ink3);margin-right:6px}}
.sec-hdr{{padding:6px 12px;background:var(--surface);border-bottom:1px solid var(--line);font-family:var(--mono);font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--ink3);display:flex;justify-content:space-between}}
.map-wrap{{padding:8px 12px;border-bottom:1px solid var(--line);background:var(--bg)}}
.stolen-box{{padding:8px 12px;border-bottom:1px solid var(--line);background:#141820;font-family:var(--mono);font-size:11px;line-height:1.6}}
.badge{{display:inline-block;padding:1px 6px;border-radius:2px;font-family:var(--mono);font-size:10.5px;border:1px solid var(--line)}}
.b-bcj{{color:#79aef8;background:#172235;border-color:#2a4269}}
.b-delta{{color:#62b88f;background:#152520;border-color:#264a3e}}
.b-stored{{color:#d19a66;background:#261f17;border-color:#4d3c28}}
.b-lz4{{color:var(--ink2);background:var(--surface)}}
table.grid{{width:100%;border-collapse:collapse}}
table.grid th{{text-align:left;padding:6px 10px;background:var(--surface);border-bottom:1px solid var(--line);border-right:1px solid var(--line);font-size:10px;text-transform:uppercase;letter-spacing:.05em;color:var(--ink3)}}
table.grid th:last-child{{border-right:none}}
table.grid td{{padding:5px 10px;border-bottom:1px solid rgba(37,42,53,.65);font-size:11.5px}}
.mono{{font-family:var(--mono);font-size:11px}}.num{{text-align:right;font-family:var(--mono);font-size:11px}}
.foot{{padding:8px 12px;background:var(--panel);font-family:var(--mono);font-size:10.5px;color:var(--ink3);line-height:1.7;word-break:break-all}}
</style></head><body><div class=\"wrap\">
<div class=\"bar\"><div><strong>kiwi-pack {}</strong> &middot; {} <span class=\"muted\">({})</span></div><div class=\"dim\">{}</div></div>
<table class=\"meta-tbl\">
<tr><td><span class=\"mk\">Size</span>{:.1} KB &rarr; <span class=\"good\">{:.1} KB</span> ({:.1}%, {:+} B)</td><td><span class=\"mk\">Entry</span>0x{:08x} &rarr; 0x{:08x}</td><td><span class=\"mk\">Stub</span>{} B (seed=0x{:x})</td></tr>
<tr><td><span class=\"mk\">pe-lens</span>{}</td><td><span class=\"mk\">CheckSum</span><span class=\"good\">{}</span></td><td><span class=\"mk\">Extras</span>rsrc={} B &middot; ov={} B &middot; tls_cb={} &middot; delay={}</td></tr>
</table>
<div class=\"sec-hdr\"><span>Virtual Address Layout</span><span>R-X code &middot; RW- data &middot; R-- rodata</span></div>
<div class=\"map-wrap\">{}</div>
{}
<table class=\"grid\"><thead><tr><th>Section</th><th>RVA</th><th style=\"text-align:right\">Raw</th><th style=\"text-align:right\">Packed</th><th>Filter / Codec</th><th style=\"text-align:right\">Ratio</th><th>W^X</th><th style=\"text-align:right\">Entropy</th></tr></thead><tbody>{}</tbody></table>
<div class=\"foot\">Orig BLAKE3 &nbsp;&nbsp;: {}<br/>Packed BLAKE3 : {}<br/>Packed SHA-256: {}<br/>Static Meta &nbsp;&nbsp;: {}</div>
</div></body></html>",
        esc(input_name),
        env!("CARGO_PKG_VERSION"),
        esc(input_name),
        esc(&sec_names),
        esc(&flags.join(" · ")),
        report.original_size as f64 / 1024.0,
        report.packed_size as f64 / 1024.0,
        report.ratio_pct,
        delta,
        report.original_oep_rva,
        report.stub_entry_rva,
        report.stub_code_size,
        report.stub_seed,
        triage_val,
        if report.checksum_valid { "Valid" } else { "Pending" },
        report.resource_bytes,
        report.overlay_bytes,
        report.tls_callbacks_count,
        report.delay_imports_count,
        svg,
        stolen_block,
        rows,
        if report.strip_meta { "(stripped)" } else { report.original_blake3.as_str() },
        report.packed_blake3,
        report.packed_sha256,
        if report.strip_meta {
            "Stripped (--strip-meta)"
        } else {
            "Present (lossless static unpack)"
        }
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
