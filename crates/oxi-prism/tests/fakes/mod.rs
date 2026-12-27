//! External third-party boundary fixtures ONLY (Sentry Cloud API, Telegram Bot API,
//! and real local HTTP/TLS target services for outside-in / smoke probes).
//!
//! Strictly ZERO internal OpenObserve mocks live here.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use oxi_prism_core::openobserve::parse_pem_certificates;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

pub struct EdgeTempFile {
    pub path: PathBuf,
}

impl EdgeTempFile {
    pub fn new(name: &str, contents: &str) -> Self {
        let path = unique_edge_path(name);
        std::fs::write(&path, contents).expect("write edge temp file");
        Self { path }
    }

    pub fn new_secret(name: &str, contents: &str) -> Self {
        let guard = Self::new(name, contents);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&guard.path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 edge secret");
        }
        guard
    }
}

impl Drop for EdgeTempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn unique_edge_path(name: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("oxi-prism-edge-{}-{id}-{name}", std::process::id()))
}

#[derive(Debug, Clone)]
pub struct EdgeRequest {
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Action taken by an external-edge HTTPS server on each received HTTP request.
pub enum EdgeResponseAction {
    Reply {
        status: u16,
        reason: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Accept and read the full HTTP POST request, then abruptly close the TLS connection
    /// without writing an HTTP response — reproducing an ambiguous post-send network drop.
    DropAfterRead,
}

pub type EdgeHandler = Arc<dyn Fn(&EdgeRequest, SocketAddr) -> EdgeResponseAction + Send + Sync>;

/// External-edge HTTPS server using a genuine ephemeral CA + leaf certificate chain (rustls/AWS-LC).
/// Used strictly for external third-party edges (Sentry Cloud API, Telegram Bot API) and real TLS targets.
pub struct ExternalHttpsEdge {
    addr: SocketAddr,
    ca_cert_file: EdgeTempFile,
    ca_der: Vec<u8>,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<EdgeRequest>>>,
    handle: Option<JoinHandle<()>>,
}

impl ExternalHttpsEdge {
    pub fn start(handler: EdgeHandler) -> Self {
        Self::start_with_validity_days(handler, 30)
    }

    pub fn start_with_validity_days(handler: EdgeHandler, validity_days: u32) -> Self {
        let dir = unique_edge_path("edge-tls");
        std::fs::create_dir_all(&dir).expect("create edge tls dir");
        let ca_key = dir.join("ca-key.pem");
        let ca_cert = dir.join("ca-cert.pem");
        let srv_key = dir.join("srv-key.pem");
        let srv_csr = dir.join("srv.csr");
        let srv_cert = dir.join("srv-cert.pem");
        let ext_cfg = dir.join("ext.cnf");

        let days_str = validity_days.to_string();
        std::fs::write(
            &ext_cfg,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        )
        .expect("write ext.cnf");

        let ca_out = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-sha256",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-pkeyopt",
                "ec_param_enc:named_curve",
                "-nodes",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_cert.to_str().unwrap(),
                "-subj",
                "/CN=Prism Edge Test CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-days",
                "60",
            ])
            .output()
            .expect("generate edge CA cert");
        assert!(
            ca_out.status.success(),
            "openssl CA failed: {}",
            String::from_utf8_lossy(&ca_out.stderr)
        );

        let csr_out = Command::new("openssl")
            .args([
                "req",
                "-new",
                "-sha256",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-pkeyopt",
                "ec_param_enc:named_curve",
                "-nodes",
                "-keyout",
                srv_key.to_str().unwrap(),
                "-out",
                srv_csr.to_str().unwrap(),
                "-subj",
                "/CN=localhost",
            ])
            .output()
            .expect("generate edge server CSR");
        assert!(
            csr_out.status.success(),
            "openssl CSR failed: {}",
            String::from_utf8_lossy(&csr_out.stderr)
        );

        let sign_out = Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-sha256",
                "-in",
                srv_csr.to_str().unwrap(),
                "-CA",
                ca_cert.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                srv_cert.to_str().unwrap(),
                "-days",
                &days_str,
                "-extfile",
                ext_cfg.to_str().unwrap(),
            ])
            .output()
            .expect("sign edge server cert");
        assert!(
            sign_out.status.success(),
            "openssl sign failed: {}",
            String::from_utf8_lossy(&sign_out.stderr)
        );

        let ca_pem = std::fs::read_to_string(&ca_cert).expect("read ca pem");
        let srv_pem = std::fs::read(&srv_cert).expect("read srv pem");
        let key_pem = std::fs::read(&srv_key).expect("read key pem");
        let _ = std::fs::remove_dir_all(&dir);

        let ca_der = parse_pem_certificates(ca_pem.as_bytes()).expect("parse ca pem")[0].clone();
        let srv_der = parse_pem_certificates(&srv_pem).expect("parse srv pem")[0].clone();
        let key_der = parse_pem_pkcs8_key(&key_pem).expect("parse key pem");
        let mut raw_server_cfg = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![
                CertificateDer::from(srv_der),
                CertificateDer::from(ca_der.clone()),
            ],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .expect("build rustls ServerConfig");
        raw_server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_cfg = Arc::new(raw_server_cfg);

        let ca_cert_file = EdgeTempFile::new("edge-ca.pem", &ca_pem);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind external https edge");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));

        let stop_bg = Arc::clone(&stop);
        let reqs_bg = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&server_cfg))
                        else {
                            continue;
                        };
                        let mut tls_stream = rustls::StreamOwned::new(conn, stream);
                        if let Some(req) = read_http_request(&mut tls_stream) {
                            let action = handler(&req, addr);
                            reqs_bg.lock().unwrap().push(req);
                            match action {
                                EdgeResponseAction::Reply {
                                    status,
                                    reason,
                                    headers,
                                    body,
                                } => {
                                    write_http_response(
                                        &mut tls_stream,
                                        status,
                                        reason,
                                        &headers,
                                        &body,
                                    );
                                }
                                EdgeResponseAction::DropAfterRead => {
                                    // Abruptly drop without sending HTTP response.
                                    drop(tls_stream);
                                }
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            ca_cert_file,
            ca_der,
            stop,
            requests,
            handle: Some(handle),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    pub fn ca_cert_path(&self) -> &Path {
        &self.ca_cert_file.path
    }

    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    pub fn recorded(&self) -> Vec<EdgeRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for ExternalHttpsEdge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Loopback HTTP protocol server for exercising OpenObserve / HTTP transport over real TCP.
pub struct LoopbackHttpEdge {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<EdgeRequest>>>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackHttpEdge {
    pub fn start(handler: EdgeHandler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback http edge");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));

        let stop_bg = Arc::clone(&stop);
        let reqs_bg = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        if let Some(req) = read_http_request(&mut stream) {
                            let action = handler(&req, addr);
                            reqs_bg.lock().unwrap().push(req);
                            match action {
                                EdgeResponseAction::Reply {
                                    status,
                                    reason,
                                    headers,
                                    body,
                                } => {
                                    write_http_response(
                                        &mut stream,
                                        status,
                                        reason,
                                        &headers,
                                        &body,
                                    );
                                }
                                EdgeResponseAction::DropAfterRead => {
                                    drop(stream);
                                }
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            requests,
            handle: Some(handle),
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub fn recorded(&self) -> Vec<EdgeRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for LoopbackHttpEdge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn parse_pem_pkcs8_key(pem: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "non-UTF8 private key PEM".to_string())?;
    let mut b64 = String::new();
    let mut in_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN PRIVATE KEY-----" {
            in_block = true;
            continue;
        }
        if trimmed == "-----END PRIVATE KEY-----" {
            break;
        }
        if in_block && !trimmed.is_empty() {
            b64.push_str(trimmed);
        }
    }
    decode_b64(&b64)
}

fn decode_b64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("invalid base64 byte in PEM key".to_string()),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn read_http_request<R: Read>(stream: &mut R) -> Option<EdgeRequest> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let end = pos + 4;
                    header_end = Some(end);
                    let header_str = String::from_utf8_lossy(&buf[..end]);
                    for line in header_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && buf.len() >= end + content_length
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let end = header_end?;
    let header_str = String::from_utf8_lossy(&buf[..end]);
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = buf[end..(end + content_length).min(buf.len())].to_vec();
    Some(EdgeRequest {
        method,
        target,
        headers,
        body,
    })
}

fn write_http_response<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}
