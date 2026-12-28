use crate::{CompressionLevel, PackReport};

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
        "R-X" | "--X" => "#5b9cf6",
        "RW-" => "#3fb984",
        "R--" => "#8b949e",
        "RWX" => "#f26b6b",
        _ => "#8b949e",
    }
}

pub fn render_pack_report_html(input_name: &str, report: &PackReport) -> String {
    let mut rows = String::new();
    for s in &report.sections {
        let prot = perm_label(s.win_protect);
        let fill = s.ratio_pct.clamp(0.0, 100.0);
        let tag = if s.stored_raw {
            " <span class=\"tag\">RAW</span>"
        } else {
            ""
        };
        rows.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">0x{:08x}</td><td class=\"mono\">{} B</td><td class=\"mono\">{} B{}</td><td><div class=\"bar\"><div class=\"fill\" style=\"width:{:.1}%\"></div></div><span class=\"mono muted\">{:.1}%</span></td><td class=\"mono\"><span class=\"perm\" style=\"border-color:{};color:{}\">{}</span></td><td class=\"mono\">{:.2} -> {:.2}</td></tr>",
            esc(&s.name),
            s.virtual_address,
            s.raw_size,
            s.compressed_size,
            tag,
            fill,
            s.ratio_pct,
            perm_color(prot),
            perm_color(prot),
            prot,
            s.orig_entropy,
            s.packed_entropy
        ));
    }

    let max_va = report
        .output_sections
        .iter()
        .map(|s| s.virtual_address.saturating_add(s.virtual_size.max(0x1000)))
        .max()
        .unwrap_or(0x10000)
        .max(1);

    let mut orig_map = String::new();
    for s in &report.sections {
        let left = (f64::from(s.virtual_address) / f64::from(max_va)) * 100.0;
        let width = ((f64::from(s.virtual_size.max(0x1000)) / f64::from(max_va)) * 100.0).max(2.0);
        let prot = perm_label(s.win_protect);
        orig_map.push_str(&format!(
            "<div class=\"seg\" title=\"{} 0x{:x} ({} B, {})\" style=\"left:{:.2}%;width:{:.2}%;background:{}\"><span>{}</span></div>",
            esc(&s.name),
            s.virtual_address,
            s.virtual_size,
            prot,
            left.min(98.0),
            width.min(100.0 - left.min(98.0)),
            perm_color(prot),
            esc(&s.name)
        ));
    }

    let mut pack_map = String::new();
    for s in &report.output_sections {
        let left = (f64::from(s.virtual_address) / f64::from(max_va)) * 100.0;
        let width = ((f64::from(s.virtual_size.max(0x1000)) / f64::from(max_va)) * 100.0).max(2.5);
        pack_map.push_str(&format!(
            "<div class=\"seg\" title=\"{} 0x{:x} ({} B, {})\" style=\"left:{:.2}%;width:{:.2}%;background:{}\"><span>{}</span></div>",
            esc(&s.name),
            s.virtual_address,
            s.virtual_size,
            esc(&s.perm),
            left.min(97.5),
            width.min(100.0 - left.min(97.5)),
            perm_color(&s.perm),
            esc(&s.name)
        ));
    }

    let mut pills = String::new();
    let add_pill = |buf: &mut String, label: &str, active: bool| {
        let cls = if active { "pill on" } else { "pill" };
        buf.push_str(&format!("<span class=\"{cls}\">{label}</span>"));
    };
    add_pill(&mut pills, if report.compression_level == CompressionLevel::Hc { "LZ4-HC" } else { "LZ4-Fast" }, true);
    add_pill(&mut pills, "Stream XOR", report.encrypted);
    add_pill(&mut pills, "ASLR", report.aslr_enabled);
    add_pill(&mut pills, "W^X Strict", true);
    add_pill(&mut pills, ".kiwipr Resources", report.resources_preserved);
    add_pill(&mut pills, "Static TLS Bridge", report.static_tls_bridged);
    add_pill(&mut pills, "Overlay Preserved", report.overlay_preserved);

    let triage_val = match (&report.pe_lens_score, &report.pe_lens_verdict) {
        (Some(score), Some(verdict)) => format!("{score}/100 ({})", esc(verdict)),
        _ => "N/A".to_string(),
    };

    let saved = report.original_size as isize - report.packed_size as isize;
    let sec_names = report
        .output_sections
        .iter()
        .map(|s| s.name.as_str())
        .collect::<Vec<_>>()
        .join(" / ");

    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/><title>kiwi-pack · {}</title><style>
:root{{--bg:#0a0b0e;--chrome:#0f1116;--card:#13161d;--line:rgba(255,255,255,.08);--ink:#eceef2;--ink2:#98a1b3;--ink3:#677082;--accent:#5b9cf6;--good:#3fb984;--mono:'JetBrains Mono',Consolas,monospace;--sans:Inter,-apple-system,sans-serif}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:13px;line-height:1.5;padding:28px}}
.wrap{{max-width:1020px;margin:0 auto}}.hdr{{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1px solid var(--line);padding-bottom:14px;margin-bottom:14px;gap:12px;flex-wrap:wrap}}
h1{{margin:0;font-size:18px;font-weight:600;letter-spacing:-.02em}}.sub{{color:var(--ink3);font-family:var(--mono);font-size:12px}}
.pills{{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:16px}}.pill{{font-family:var(--mono);font-size:11px;padding:3px 8px;border-radius:4px;border:1px solid var(--line);color:var(--ink3);background:var(--chrome)}}
.pill.on{{border-color:rgba(91,156,246,.38);color:#c9dfff;background:rgba(91,156,246,.09)}}
.strip{{display:flex;flex-wrap:wrap;border:1px solid var(--line);border-radius:6px;background:var(--chrome);margin-bottom:18px}}
.cell{{padding:10px 14px;border-right:1px solid var(--line);flex:1;min-width:126px}}.cell:last-child{{border-right:none}}
.k{{font-size:10px;text-transform:uppercase;letter-spacing:.06em;color:var(--ink3)}}.v{{font-family:var(--mono);font-size:13.5px;font-weight:500;margin-top:2px}}
.v.good{{color:var(--good)}}.map-box{{border:1px solid var(--line);border-radius:6px;background:var(--chrome);padding:14px;margin-bottom:18px}}
.map-title{{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--ink3);margin-bottom:10px}}
.track-row{{display:flex;align-items:center;gap:10px;margin-bottom:8px}}.track-row:last-child{{margin-bottom:0}}
.track-lbl{{width:68px;font-family:var(--mono);font-size:11px;color:var(--ink2)}}.track{{position:relative;flex:1;height:22px;background:var(--bg);border:1px solid var(--line);border-radius:4px;overflow:hidden}}
.seg{{position:absolute;top:2px;bottom:2px;border-radius:3px;opacity:.85;overflow:hidden;display:flex;align-items:center;padding:0 5px}}
.seg span{{font-family:var(--mono);font-size:10px;color:#0a0b0e;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
table{{width:100%;border-collapse:collapse;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:var(--chrome)}}
th{{text-align:left;font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--ink3);padding:8px 10px;border-bottom:1px solid var(--line)}}
td{{padding:8px 10px;border-bottom:1px solid var(--line)}}.mono{{font-family:var(--mono);font-size:12px}}.muted{{color:var(--ink2)}}
.bar{{display:inline-block;width:64px;height:6px;background:var(--bg);border:1px solid var(--line);border-radius:3px;overflow:hidden;vertical-align:middle;margin-right:7px}}
.fill{{height:100%;background:var(--accent)}}.perm{{font-size:11px;padding:1px 6px;border-radius:3px;border:1px solid}}
.tag{{font-size:10px;padding:1px 4px;border-radius:3px;border:1px solid var(--line);color:var(--ink2);margin-left:4px}}
.foot{{margin-top:14px;color:var(--ink3);font-family:var(--mono);font-size:11px;word-break:break-all;line-height:1.7}}
</style></head><body><div class=\"wrap\">
<div class=\"hdr\"><h1>kiwi-pack · {}</h1><span class=\"sub\">W^X PE32+ ({})</span></div>
<div class=\"pills\">{}</div>
<div class=\"strip\">
<div class=\"cell\"><div class=\"k\">Original</div><div class=\"v\">{:.1} KB</div></div>
<div class=\"cell\"><div class=\"k\">Packed</div><div class=\"v good\">{:.1} KB ({:.1}%)</div></div>
<div class=\"cell\"><div class=\"k\">Delta</div><div class=\"v\">{:+} B</div></div>
<div class=\"cell\"><div class=\"k\">OEP -> Stub</div><div class=\"v\">0x{:06x} -> 0x{:06x}</div></div>
<div class=\"cell\"><div class=\"k\">Stub Size</div><div class=\"v\">{} B</div></div>
<div class=\"cell\"><div class=\"k\">pe-lens</div><div class=\"v\">{}</div></div>
<div class=\"cell\"><div class=\"k\">CheckSum</div><div class=\"v good\">{}</div></div>
</div>
<div class=\"map-box\"><div class=\"map-title\">Virtual Address Layout (0x0 .. 0x{:x})</div>
<div class=\"track-row\"><div class=\"track-lbl\">Original</div><div class=\"track\">{}</div></div>
<div class=\"track-row\"><div class=\"track-lbl\">Packed</div><div class=\"track\">{}</div></div>
</div>
<table><thead><tr><th>Section</th><th>RVA</th><th>Raw</th><th>Packed</th><th>Ratio</th><th>W^X</th><th>Entropy</th></tr></thead><tbody>{}</tbody></table>
<div class=\"foot\">Original BLAKE3: {}<br/>Packed BLAKE3: {}<br/>Packed SHA-256: {}</div>
</div></body></html>",
        esc(input_name),
        esc(input_name),
        esc(&sec_names),
        pills,
        report.original_size as f64 / 1024.0,
        report.packed_size as f64 / 1024.0,
        report.ratio_pct,
        -saved,
        report.original_oep_rva,
        report.stub_entry_rva,
        report.stub_code_size,
        triage_val,
        if report.checksum_valid { "Valid" } else { "Pending" },
        max_va,
        orig_map,
        pack_map,
        rows,
        report.original_blake3,
        report.packed_blake3,
        report.packed_sha256
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
