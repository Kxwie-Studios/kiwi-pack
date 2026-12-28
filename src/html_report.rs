use crate::PackReport;

pub fn render_pack_report_html(input_name: &str, report: &PackReport) -> String {
    let mut rows = String::new();
    for s in &report.sections {
        let prot = match s.win_protect {
            0x20 => "R-X",
            0x02 => "R--",
            0x04 => "RW-",
            0x40 => "RWX",
            _ => "R--",
        };
        rows.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">0x{:08x}</td><td class=\"mono\">{} B</td><td class=\"mono\">{} B</td><td class=\"mono\">{:.1}%</td><td class=\"mono\">{}</td><td class=\"mono\">{:.2} -> {:.2}</td></tr>",
            esc(&s.name),
            s.virtual_address,
            s.raw_size,
            s.compressed_size,
            s.ratio_pct,
            prot,
            s.orig_entropy,
            s.packed_entropy
        ));
    }
    let saved = report.original_size as isize - report.packed_size as isize;
    let mode = if report.encrypted { "LZ4 + Stream XOR" } else { "LZ4 Block" };
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/><title>kiwi-pack · {}</title><style>
:root{{--bg:#0a0b0e;--chrome:#0f1116;--line:rgba(255,255,255,.08);--ink:#eceef2;--ink2:#98a1b3;--ink3:#677082;--accent:#5b9cf6;--good:#3fb984;--mono:'JetBrains Mono',Consolas,monospace;--sans:Inter,-apple-system,sans-serif}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:13px;line-height:1.5;padding:28px}}
.wrap{{max-width:960px;margin:0 auto}}.hdr{{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1px solid var(--line);padding-bottom:14px;margin-bottom:18px}}
h1{{margin:0;font-size:18px;font-weight:600;letter-spacing:-.02em}}.sub{{color:var(--ink3);font-family:var(--mono);font-size:12px}}
.strip{{display:flex;flex-wrap:wrap;border:1px solid var(--line);border-radius:6px;background:var(--chrome);margin-bottom:18px}}
.cell{{padding:10px 16px;border-right:1px solid var(--line);flex:1;min-width:130px}}.cell:last-child{{border-right:none}}
.k{{font-size:10px;text-transform:uppercase;letter-spacing:.06em;color:var(--ink3)}}.v{{font-family:var(--mono);font-size:14px;font-weight:500;margin-top:2px}}
.v.good{{color:var(--good)}}table{{width:100%;border-collapse:collapse;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:var(--chrome)}}
th{{text-align:left;font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--ink3);padding:8px 10px;border-bottom:1px solid var(--line)}}
td{{padding:8px 10px;border-bottom:1px solid var(--line)}}.mono{{font-family:var(--mono);font-size:12px}}.foot{{margin-top:14px;color:var(--ink3);font-family:var(--mono);font-size:11px;word-break:break-all}}
</style></head><body><div class=\"wrap\">
<div class=\"hdr\"><h1>kiwi-pack · {}</h1><span class=\"sub\">{} · W^X PE32+ (.kiwip0 / .kiwip1 / .kiwipd)</span></div>
<div class=\"strip\">
<div class=\"cell\"><div class=\"k\">Original</div><div class=\"v\">{:.1} KB</div></div>
<div class=\"cell\"><div class=\"k\">Packed</div><div class=\"v good\">{:.1} KB ({:.1}%)</div></div>
<div class=\"cell\"><div class=\"k\">Delta</div><div class=\"v\">{:+} B</div></div>
<div class=\"cell\"><div class=\"k\">OEP -> Stub</div><div class=\"v\">0x{:06x} -> 0x{:06x}</div></div>
<div class=\"cell\"><div class=\"k\">Stub Size</div><div class=\"v\">{} B</div></div>
<div class=\"cell\"><div class=\"k\">CheckSum</div><div class=\"v good\">{}</div></div>
</div>
<table><thead><tr><th>Section</th><th>RVA</th><th>Raw</th><th>Packed</th><th>Ratio</th><th>W^X</th><th>Entropy</th></tr></thead><tbody>{}</tbody></table>
<div class=\"foot\">Original BLAKE3: {}<br/>Packed BLAKE3: {}<br/>Packed SHA-256: {}</div>
</div></body></html>",
        esc(input_name),
        esc(input_name),
        mode,
        report.original_size as f64 / 1024.0,
        report.packed_size as f64 / 1024.0,
        report.ratio_pct,
        -saved,
        report.original_oep_rva,
        report.stub_entry_rva,
        report.stub_code_size,
        if report.checksum_valid { "Valid" } else { "Pending" },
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
