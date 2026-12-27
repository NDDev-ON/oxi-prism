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

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

pub fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_oxi-prism")
}

pub struct TempFileGuard {
    pub path: PathBuf,
}

impl TempFileGuard {
    pub fn new(name: &str, contents: &str) -> Self {
        let path = unique_temp_path(name);
        std::fs::write(&path, contents).expect("write temp test file");
        Self { path }
    }

    pub fn new_secret(name: &str, contents: &str) -> Self {
        let guard = Self::new(name, contents);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&guard.path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 temp secret file");
        }
        guard
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn unique_temp_path(name: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "oxi-prism-p2-test-{}-{id}-{name}",
        std::process::id()
    ))
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

pub type MockHandler = Arc<
    dyn Fn(&RecordedRequest, SocketAddr) -> (u16, &'static str, Vec<(String, String)>, Vec<u8>)
        + Send
        + Sync,
>;

pub struct SyntheticHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: Option<JoinHandle<()>>,
}

impl SyntheticHttpServer {
    pub fn start(handler: MockHandler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind synthetic http server");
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
                            let (status, reason, headers, body) = handler(&req, addr);
                            reqs_bg.lock().unwrap().push(req);
                            write_http_response(&mut stream, status, reason, &headers, &body);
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
        format!("http://{}", self.addr)
    }

    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for SyntheticHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub struct SyntheticHttpsServer {
    addr: SocketAddr,
    ca_cert_file: TempFileGuard,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: Option<JoinHandle<()>>,
}

impl SyntheticHttpsServer {
    pub fn start(handler: MockHandler) -> Self {
        let dir = unique_temp_path("tls-dir");
        std::fs::create_dir_all(&dir).expect("create tls temp dir");
        let ca_key = dir.join("ca-key.pem");
        let ca_cert = dir.join("ca-cert.pem");
        let srv_key = dir.join("srv-key.pem");
        let srv_csr = dir.join("srv.csr");
        let srv_cert = dir.join("srv-cert.pem");
        let ext_file = dir.join("srv-ext.cnf");

        std::fs::write(
            &ext_file,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        )
        .expect("write openssl ext");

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
                "-days",
                "1",
                "-subj",
                "/CN=oxi-prism-test-ca",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_cert.to_str().unwrap(),
            ])
            .output()
            .expect("generate ephemeral test ca");
        assert!(
            ca_out.status.success(),
            "openssl ca failed: {}",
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
                "-subj",
                "/CN=127.0.0.1",
                "-keyout",
                srv_key.to_str().unwrap(),
                "-out",
                srv_csr.to_str().unwrap(),
            ])
            .output()
            .expect("generate ephemeral server csr");
        assert!(
            csr_out.status.success(),
            "openssl csr failed: {}",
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
                "-days",
                "1",
                "-extfile",
                ext_file.to_str().unwrap(),
                "-out",
                srv_cert.to_str().unwrap(),
            ])
            .output()
            .expect("sign ephemeral server cert");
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
            vec![CertificateDer::from(srv_der), CertificateDer::from(ca_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .expect("build rustls ServerConfig");
        raw_server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_cfg = Arc::new(raw_server_cfg);

        let ca_cert_file = TempFileGuard::new("ca.pem", &ca_pem);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind synthetic https server");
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
                            let (status, reason, headers, body) = handler(&req, addr);
                            reqs_bg.lock().unwrap().push(req);
                            write_http_response(&mut tls_stream, status, reason, &headers, &body);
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
            stop,
            requests,
            handle: Some(handle),
        }
    }

    pub fn base_url(&self) -> String {
        format!("https://{}", self.addr)
    }

    pub fn ca_cert_path(&self) -> &Path {
        &self.ca_cert_file.path
    }

    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for SyntheticHttpsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn parse_pem_pkcs8_key(pem_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(pem_bytes).map_err(|_| "invalid utf8")?;
    let mut b64 = String::new();
    let mut inside = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with("-----BEGIN ") && line.ends_with("PRIVATE KEY-----") {
            inside = true;
        } else if line.starts_with("-----END ") && line.ends_with("PRIVATE KEY-----") {
            break;
        } else if inside {
            b64.push_str(line);
        }
    }
    let wrapped = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
    let mut decoded = parse_pem_certificates(wrapped.as_bytes())?;
    Ok(decoded.remove(0))
}

fn read_http_request<S: Read>(stream: &mut S) -> Option<RecordedRequest> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let header_text = String::from_utf8_lossy(&buf[..end]);
            for line in header_text.lines().skip(1) {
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

    let end = header_end?;
    let header_text = String::from_utf8_lossy(&buf[..end]);
    let mut lines = header_text.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = buf[end..].to_vec();
    Some(RecordedRequest {
        method,
        target,
        headers,
        body,
    })
}

fn write_http_response<S: Write>(
    stream: &mut S,
    status: u16,
    reason: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}
