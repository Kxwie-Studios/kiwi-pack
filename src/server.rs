use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pe_lens::{analyze_bytes, AnalyzeOptions};
use serde::Serialize;

use crate::bench::{bench_pe, BenchReport};
use crate::diff::{diff_pe_bytes, PeDiffReport};
use crate::html_report::render_pack_report_html;
use crate::packer::{
    disassemble_packed_stub, inspect_packed, pack_pe, unpack_pe, verify_packed,
    verify_payload_integrity, StubDisasmLine,
};
use crate::pe::{ParsedPe64, IMAGE_FILE_DLL};
use crate::{
    blake3_hex, sha256_hex, shannon_entropy, CompressionLevel, PackInfo, PackOptions, PackReport,
    PayloadVerifyReport, StreamCipher, UnpackReport,
};

const UI_TEMPLATE: &str = include_str!("ui_template.html");
const MAX_HEADER_LINES: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8192;
const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_CONCURRENT_CONNS: usize = 16;

#[derive(Debug, Clone, Serialize)]
struct InputSectionRow {
    name: String,
    virtual_address: u32,
    virtual_size: u32,
    raw_size: u32,
    perm: String,
    entropy: f64,
}

#[derive(Debug, Clone, Serialize)]
struct InputSummary {
    name: String,
    size: usize,
    entry_point_rva: u32,
    image_base: u64,
    entropy: f64,
    blake3: String,
    sha256: String,
    is_dll: bool,
    already_packed: bool,
    pe_lens_score: Option<u8>,
    pe_lens_verdict: Option<String>,
    sections: Vec<InputSectionRow>,
}

#[derive(Debug, Clone, Serialize)]
struct WorkbenchSnapshot {
    input: Option<InputSummary>,
    pack_report: Option<PackReport>,
    pack_info: Option<PackInfo>,
    diff: Option<PeDiffReport>,
    bench: Option<BenchReport>,
    unpack_report: Option<UnpackReport>,
    payload_verify: Option<PayloadVerifyReport>,
    stub_disasm: Vec<StubDisasmLine>,
    has_packed_bytes: bool,
    has_restored_bytes: bool,
}

#[derive(Default)]
struct ServerState {
    input_name: String,
    input_bytes: Option<Vec<u8>>,
    input_summary: Option<InputSummary>,
    packed_bytes: Option<Vec<u8>>,
    restored_bytes: Option<Vec<u8>>,
    pack_report: Option<PackReport>,
    pack_info: Option<PackInfo>,
    diff: Option<PeDiffReport>,
    bench: Option<BenchReport>,
    unpack_report: Option<UnpackReport>,
    payload_verify: Option<PayloadVerifyReport>,
    stub_disasm: Vec<StubDisasmLine>,
}

impl ServerState {
    fn snapshot(&self) -> WorkbenchSnapshot {
        WorkbenchSnapshot {
            input: self.input_summary.clone(),
            pack_report: self.pack_report.clone(),
            pack_info: self.pack_info.clone(),
            diff: self.diff.clone(),
            bench: self.bench.clone(),
            unpack_report: self.unpack_report.clone(),
            payload_verify: self.payload_verify.clone(),
            stub_disasm: self.stub_disasm.clone(),
            has_packed_bytes: self.packed_bytes.is_some(),
            has_restored_bytes: self.restored_bytes.is_some(),
        }
    }

    fn load_bytes(&mut self, name: String, bytes: Vec<u8>) -> Result<(), String> {
        let pe = ParsedPe64::parse(&bytes)?;
        let is_dll = (pe.characteristics & IMAGE_FILE_DLL) != 0;
        let already_packed = pe.sections.iter().any(|s| s.name == ".kiwip1");
        let (pe_lens_score, pe_lens_verdict) =
            match analyze_bytes(&name, &bytes, &AnalyzeOptions::default()) {
                Ok(rep) => (Some(rep.triage.score), Some(rep.triage.verdict)),
                Err(_) => (None, None),
            };

        let mut sections = Vec::with_capacity(pe.sections.len());
        for s in &pe.sections {
            let start = s.raw_offset as usize;
            let avail = if s.raw_size > 0 && start < bytes.len() {
                (s.raw_size as usize).min(bytes.len() - start)
            } else {
                0
            };
            let slice = if avail > 0 {
                &bytes[start..start + avail]
            } else {
                &[]
            };
            let perm = match s.to_win_protect() {
                0x20 => "R-X",
                0x10 => "--X",
                0x04 => "RW-",
                0x40 => "RWX",
                _ => "R--",
            }
            .to_string();
            sections.push(InputSectionRow {
                name: s.name.clone(),
                virtual_address: s.virtual_address,
                virtual_size: s.virtual_size,
                raw_size: s.raw_size,
                perm,
                entropy: shannon_entropy(slice),
            });
        }

        self.input_name = name.clone();
        self.input_summary = Some(InputSummary {
            name,
            size: bytes.len(),
            entry_point_rva: pe.entry_point_rva,
            image_base: pe.image_base,
            entropy: shannon_entropy(&bytes),
            blake3: blake3_hex(&bytes),
            sha256: sha256_hex(&bytes),
            is_dll,
            already_packed,
            pe_lens_score,
            pe_lens_verdict,
            sections,
        });

        self.pack_report = None;
        self.diff = None;
        self.bench = None;
        self.unpack_report = None;
        self.payload_verify = None;
        self.restored_bytes = None;

        if already_packed {
            self.pack_info = inspect_packed(&bytes).ok();
            self.stub_disasm = disassemble_packed_stub(&bytes, 256).unwrap_or_default();
            self.packed_bytes = Some(bytes.clone());
        } else {
            self.pack_info = None;
            self.stub_disasm.clear();
            self.packed_bytes = None;
        }
        self.input_bytes = Some(bytes);
        Ok(())
    }
}

pub fn generate_csrf_token() -> String {
    let mut h1 = RandomState::new().build_hasher();
    let mut h2 = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h1.write_u128(nanos);
    h1.write_u32(std::process::id());
    h2.write_u128(nanos.rotate_left(29));
    h2.write_u32(std::process::id().wrapping_mul(0x9e37_79b9));
    format!("{:016x}{:016x}", h1.finish(), h2.finish())
}

pub struct ServerHandle {
    pub addr: SocketAddr,
    pub csrf: String,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl ServerHandle {
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

pub fn start_background_server(
    port: u16,
    initial_file: Option<&Path>,
) -> std::io::Result<ServerHandle> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let csrf = generate_csrf_token();
    let csrf_arc = Arc::new(csrf.clone());
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let mut init_state = ServerState::default();
    if let Some(path) = initial_file {
        if let Ok(bytes) = fs::read(path) {
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "sample.exe".to_string());
            let _ = init_state.load_bytes(name, bytes);
        }
    }
    let state = Arc::new(Mutex::new(init_state));

    let join = thread::spawn(move || {
        while !shutdown_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if active_conns.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNS {
                        drop(stream);
                        continue;
                    }
                    active_conns.fetch_add(1, Ordering::SeqCst);
                    let csrf_req = Arc::clone(&csrf_arc);
                    let shut_req = Arc::clone(&shutdown_clone);
                    let st_req = Arc::clone(&state);
                    let conns_req = Arc::clone(&active_conns);
                    thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
                        handle_client(stream, &csrf_req, &shut_req, &st_req);
                        conns_req.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
    });

    Ok(ServerHandle {
        addr,
        csrf,
        shutdown,
        join: Some(join),
    })
}

pub fn run_ui_server(
    port: u16,
    initial_file: Option<&Path>,
    open_browser: bool,
    app_window: bool,
) -> std::io::Result<()> {
    let handle = start_background_server(port, initial_file)?;
    let url = format!("http://127.0.0.1:{}/", handle.addr.port());
    eprintln!("kiwi-pack workstation listening on {url}");
    if open_browser {
        launch_local_window(&url, app_window);
    }
    while !handle.shutdown.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(120));
    }
    handle.stop();
    Ok(())
}

fn launch_local_window(url: &str, app_window: bool) {
    #[cfg(windows)]
    {
        if app_window {
            let candidates = [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            ];
            for browser in candidates {
                if Path::new(browser).exists()
                    && Command::new(browser)
                        .arg(format!("--app={url}"))
                        .arg("--window-size=1360,860")
                        .spawn()
                        .is_ok()
                {
                    return;
                }
            }
        }
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = (url, app_window);
    }
}

fn handle_client(
    mut stream: TcpStream,
    csrf: &str,
    shutdown: &Arc<AtomicBool>,
    state: &Arc<Mutex<ServerState>>,
) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let target = parts[1];

    let mut headers: HashMap<String, String> = HashMap::new();
    for _ in 0..MAX_HEADER_LINES {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 || line == "\r\n" || line == "\n" || n > MAX_HEADER_LINE_BYTES {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let host = headers.get("host").map(String::as_str).unwrap_or("");
    if !is_loopback_host(host) {
        write_json_error(&mut stream, 403, "Forbidden Host header");
        return;
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_UPLOAD_BYTES {
        write_json_error(&mut stream, 413, "Payload exceeds 64 MiB limit");
        return;
    }

    let mut body_buf = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
        write_json_error(&mut stream, 400, "Incomplete request body");
        return;
    }

    let token = headers
        .get("x-kiwi-pack-token")
        .map(String::as_str)
        .unwrap_or("");
    if method == "POST" && token != csrf {
        write_json_error(&mut stream, 403, "Invalid or missing X-Kiwi-Pack-Token");
        return;
    }

    let path = target.split('?').next().unwrap_or(target);

    match (method, path) {
        ("GET", "/") => {
            let html = UI_TEMPLATE
                .replace("__KIWI_PACK_CSRF__", csrf)
                .replace("__KIWI_PACK_VERSION__", env!("CARGO_PKG_VERSION"));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data: blob:; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
                html.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(html.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
        }
        ("GET", "/api/state") => {
            let snap = state.lock().map(|s| s.snapshot()).ok();
            let body = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
            write_response(&mut stream, 200, "OK", "application/json", &body);
        }
        ("POST", "/api/load-path") => {
            #[derive(serde::Deserialize)]
            struct LoadReq {
                path: String,
            }
            let Ok(req) = serde_json::from_slice::<LoadReq>(&body_buf) else {
                write_json_error(&mut stream, 400, "Invalid JSON payload");
                return;
            };
            let p = PathBuf::from(req.path.trim());
            let raw = req.path.trim();
            if raw.is_empty() || raw.starts_with("\\\\") || raw.starts_with("//") {
                write_json_error(&mut stream, 400, "Supply a local PE32+ executable path");
                return;
            }
            let bytes = match fs::read(&p) {
                Ok(b) if b.len() <= MAX_UPLOAD_BYTES => b,
                Ok(_) => {
                    write_json_error(&mut stream, 413, "File exceeds 64 MiB limit");
                    return;
                }
                Err(e) => {
                    write_json_error(&mut stream, 400, &format!("Failed reading file: {e}"));
                    return;
                }
            };
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "sample.exe".to_string());
            let res = state.lock().map(|mut st| {
                st.load_bytes(name, bytes)?;
                Ok::<WorkbenchSnapshot, String>(st.snapshot())
            });
            match res {
                Ok(Ok(snap)) => {
                    let body = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Ok(Err(e)) => write_json_error(&mut stream, 400, &e),
                Err(_) => write_json_error(&mut stream, 500, "State lock error"),
            }
        }
        ("POST", "/api/upload") => {
            if body_buf.is_empty() {
                write_json_error(&mut stream, 400, "Empty upload body");
                return;
            }
            let raw_name = headers
                .get("x-file-name")
                .map(String::as_str)
                .unwrap_or("sample.exe");
            let safe_name = sanitize_name(raw_name);
            let res = state.lock().map(|mut st| {
                st.load_bytes(safe_name, body_buf)?;
                Ok::<WorkbenchSnapshot, String>(st.snapshot())
            });
            match res {
                Ok(Ok(snap)) => {
                    let body = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Ok(Err(e)) => write_json_error(&mut stream, 400, &e),
                Err(_) => write_json_error(&mut stream, 500, "State lock error"),
            }
        }
        ("POST", "/api/pack") => {
            #[derive(Default, serde::Deserialize)]
            struct PackReq {
                level: Option<String>,
                bcj: Option<bool>,
                delta: Option<bool>,
                encrypt: Option<bool>,
                cipher: Option<String>,
                seed: Option<String>,
                chain_keys: Option<bool>,
                verify_sections: Option<bool>,
                runtime_integrity: Option<bool>,
                wipe_packed: Option<bool>,
                stolen_oep: Option<bool>,
                strip_meta: Option<bool>,
                keep_resources: Option<bool>,
                preserve_overlay: Option<bool>,
                verify: Option<bool>,
            }
            let req = serde_json::from_slice::<PackReq>(&body_buf).unwrap_or_default();
            let level = match req.level.as_deref() {
                Some("fast") => CompressionLevel::Fast,
                Some("max") => CompressionLevel::Max,
                _ => CompressionLevel::Hc,
            };
            let (mut encrypt, cipher) = match req.cipher.as_deref() {
                Some("arx-cbc") => (true, StreamCipher::ArxCbc),
                Some("arx") => (true, StreamCipher::Arx),
                Some("lcg") => (true, StreamCipher::Lcg),
                Some("none") => (false, StreamCipher::Arx),
                _ => (req.encrypt.unwrap_or(false), StreamCipher::Arx),
            };
            let chain_keys = req.chain_keys.unwrap_or(false);
            if chain_keys {
                encrypt = true;
            }
            let seed = req.seed.as_deref().and_then(parse_seed);
            let strip_meta = req.strip_meta.unwrap_or(false);
            let opts = PackOptions {
                encrypt,
                cipher,
                seed,
                allow_expansion: true,
                level,
                bcj: req.bcj.unwrap_or(true),
                delta: req.delta.unwrap_or(true),
                keep_resources: req.keep_resources.unwrap_or(true),
                preserve_overlay: req.preserve_overlay.unwrap_or(true),
                runtime_integrity: req.runtime_integrity.unwrap_or(true),
                wipe_packed: req.wipe_packed.unwrap_or(false),
                chain_keys,
                strip_meta,
                stolen_oep: req.stolen_oep.unwrap_or(false),
                verify_sections: req.verify_sections.unwrap_or(false),
            };
            let verify_after = req.verify.unwrap_or(true);

            let input_opt = state.lock().ok().and_then(|s| s.input_bytes.clone());
            let Some(input_bytes) = input_opt else {
                write_json_error(&mut stream, 400, "Load a PE32+ executable first");
                return;
            };

            match pack_pe(&input_bytes, &opts) {
                Ok((packed, report)) => {
                    let info = inspect_packed(&packed).ok();
                    let diff = diff_pe_bytes(&input_bytes, &packed).ok();
                    let disasm = disassemble_packed_stub(&packed, 256).unwrap_or_default();
                    let (verify_rep, payload_rep) = if verify_after {
                        if opts.strip_meta {
                            (None, verify_payload_integrity(&packed).ok())
                        } else {
                            (
                                verify_packed(&packed).ok(),
                                verify_payload_integrity(&packed).ok(),
                            )
                        }
                    } else {
                        (None, None)
                    };
                    let snap = if let Ok(mut st) = state.lock() {
                        st.packed_bytes = Some(packed);
                        st.pack_report = Some(report);
                        st.pack_info = info;
                        st.diff = diff;
                        st.stub_disasm = disasm;
                        st.unpack_report = verify_rep;
                        st.payload_verify = payload_rep;
                        st.snapshot()
                    } else {
                        write_json_error(&mut stream, 500, "State lock error");
                        return;
                    };
                    let body = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Err(err) => write_json_error(&mut stream, 400, &err),
            }
        }
        ("POST", "/api/bench") => {
            let input_opt = state.lock().ok().and_then(|s| s.input_bytes.clone());
            let Some(input_bytes) = input_opt else {
                write_json_error(&mut stream, 400, "Load a PE32+ executable or DLL first");
                return;
            };
            match bench_pe(&input_bytes) {
                Ok(report) => {
                    let snap = if let Ok(mut st) = state.lock() {
                        st.bench = Some(report);
                        st.snapshot()
                    } else {
                        write_json_error(&mut stream, 500, "State lock error");
                        return;
                    };
                    let body = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Err(err) => write_json_error(&mut stream, 400, &err),
            }
        }
        ("POST", "/api/unpack") => {
            let src_opt = state
                .lock()
                .ok()
                .and_then(|s| s.packed_bytes.clone().or_else(|| s.input_bytes.clone()));
            let Some(packed) = src_opt else {
                write_json_error(&mut stream, 400, "No packed binary loaded");
                return;
            };
            match unpack_pe(&packed) {
                Ok((restored, rep)) => {
                    let snap = if let Ok(mut st) = state.lock() {
                        st.restored_bytes = Some(restored);
                        st.unpack_report = Some(rep);
                        st.snapshot()
                    } else {
                        write_json_error(&mut stream, 500, "State lock error");
                        return;
                    };
                    let body = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Err(err) => write_json_error(&mut stream, 400, &err),
            }
        }
        ("GET", "/api/download/packed") => {
            if token != csrf {
                write_json_error(&mut stream, 403, "Invalid or missing X-Kiwi-Pack-Token");
                return;
            }
            let item = state
                .lock()
                .ok()
                .and_then(|s| s.packed_bytes.clone().map(|b| (s.input_name.clone(), b)));
            if let Some((name, bytes)) = item {
                let (stem, ext) = split_pe_name(&name);
                write_attachment(&mut stream, &format!("{stem}.packed.{ext}"), &bytes);
            } else {
                write_json_error(&mut stream, 404, "No packed binary available");
            }
        }
        ("GET", "/api/download/restored") => {
            if token != csrf {
                write_json_error(&mut stream, 403, "Invalid or missing X-Kiwi-Pack-Token");
                return;
            }
            let item = state
                .lock()
                .ok()
                .and_then(|s| s.restored_bytes.clone().map(|b| (s.input_name.clone(), b)));
            if let Some((name, bytes)) = item {
                let (stem, ext) = split_pe_name(&name);
                write_attachment(&mut stream, &format!("{stem}.restored.{ext}"), &bytes);
            } else {
                write_json_error(&mut stream, 404, "No restored binary available");
            }
        }
        ("GET", "/api/report/html") => {
            if token != csrf {
                write_json_error(&mut stream, 403, "Invalid or missing X-Kiwi-Pack-Token");
                return;
            }
            let item = state
                .lock()
                .ok()
                .and_then(|s| s.pack_report.clone().map(|r| (s.input_name.clone(), r)));
            if let Some((name, rep)) = item {
                let html = render_pack_report_html(&name, &rep);
                let safe = sanitize_name(&format!("{name}.report.html"));
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Disposition: attachment; filename=\"{safe}\"\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n",
                    html.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(html.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Write);
            } else {
                write_json_error(
                    &mut stream,
                    404,
                    "Pack a binary before exporting HTML report",
                );
            }
        }
        ("POST", "/api/shutdown") => {
            shutdown.store(true, Ordering::SeqCst);
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                br#"{"ok":true}"#,
            );
        }
        _ => write_response(&mut stream, 404, "Not Found", "text/plain", b"Not found"),
    }
}

fn parse_seed(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn split_pe_name(name: &str) -> (&str, &str) {
    if let Some(stem) = name
        .strip_suffix(".dll")
        .or_else(|| name.strip_suffix(".DLL"))
    {
        (stem, "dll")
    } else if let Some(stem) = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".EXE"))
    {
        (stem, "exe")
    } else {
        (name, "exe")
    }
}

fn sanitize_name(raw: &str) -> String {
    let base = raw.rsplit(['\\', '/']).next().unwrap_or("sample.exe");
    let clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "sample.exe".to_string()
    } else {
        clean
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let without_port = h.split(':').next().unwrap_or("");
    matches!(without_port, "127.0.0.1" | "localhost") || h.starts_with("[::1]")
}

fn write_attachment(stream: &mut TcpStream, filename: &str, bytes: &[u8]) {
    let safe = sanitize_name(filename);
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{safe}\"\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(bytes);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn write_response(stream: &mut TcpStream, status: u16, reason: &str, ctype: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn write_json_error(stream: &mut TcpStream, status: u16, msg: &str) {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let body = serde_json::json!({ "error": msg }).to_string();
    write_response(stream, status, reason, "application/json", body.as_bytes());
}
