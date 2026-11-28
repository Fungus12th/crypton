use crypton_core::{VaultManager, CHUNK_SIZE};
use crypton_win::{CryptonDAVProvider, CryptonDAVServer};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn send_raw_http(port: u16, req: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(req).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("Missing HTTP header delimiter");
    let hdr_str = String::from_utf8_lossy(&raw[..split_pos]).into_owned();
    let body = raw[split_pos + 4..].to_vec();
    let status = hdr_str
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, hdr_str, body)
}

#[test]
fn webdav_security_propfind_put_range_get_move_delete_and_limit_callback() {
    let tmp = TempDir::new().unwrap();
    let drive = tmp.path().join("vault");
    std::fs::create_dir_all(&drive).unwrap();

    VaultManager::init_vault(&drive, "WinDavPass!", 1, 8192, 1).unwrap();
    let mvk = VaultManager::unlock_vault(&drive, "WinDavPass!").unwrap();

    let alert_hit = Arc::new(AtomicBool::new(false));
    let alert_cb_flag = alert_hit.clone();
    let prov = Arc::new(
        CryptonDAVProvider::new(
            &drive,
            mvk.clone(),
            false,
            Some(50),
            Some(Arc::new(move |rel, sz, act| {
                if rel == "docs/renamed.bin" && sz > 50 && act == "read" {
                    alert_cb_flag.store(true, Ordering::SeqCst);
                }
            })),
        )
        .unwrap(),
    );
    let mut srv = CryptonDAVServer::start(prov.clone()).unwrap();
    let port = srv.port;

    // 1. Browser CSRF / DNS rebinding must be blocked with 403
    let (st, _, _) = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 403);

    let (st, _, _) = send_raw_http(
        port,
        b"PROPFIND / HTTP/1.1\r\nHost: evil.attacker.local\r\nDepth: 1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 403);

    // 2. OPTIONS & MKCOL
    let (st, hdr, _) = send_raw_http(
        port,
        format!("OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 200);
    assert!(hdr.contains("DAV: 1, 2"));

    let (st, _, _) = send_raw_http(
        port,
        format!("MKCOL /docs HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 201);

    // 3. PUT multi-chunk payload with Expect: 100-continue
    let payload: Vec<u8> = (0..(CHUNK_SIZE * 2 + 333)).map(|i| (i % 241) as u8).collect();
    let mut put_stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    put_stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let put_hdr = format!(
        "PUT /docs/temp%20file.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    put_stream.write_all(put_hdr.as_bytes()).unwrap();
    put_stream.flush().unwrap();
    let mut cont_buf = [0u8; 64];
    let n = put_stream.read(&mut cont_buf).unwrap();
    assert!(String::from_utf8_lossy(&cont_buf[..n]).contains("100 Continue"));
    put_stream.write_all(&payload).unwrap();
    put_stream.flush().unwrap();
    let mut put_resp = String::new();
    put_stream.read_to_string(&mut put_resp).unwrap();
    assert!(put_resp.starts_with("HTTP/1.1 201 Created"), "{put_resp}");

    // 4. LOCK / PROPPATCH / MOVE / UNLOCK + PROPFIND XML
    let (st, hdr, _) = send_raw_http(
        port,
        format!("LOCK /docs/temp%20file.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 200);
    let lock_tok = hdr
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("lock-token:"))
        .unwrap()
        .split_once(':')
        .unwrap()
        .1
        .trim()
        .to_string();

    let (st, _, _) = send_raw_http(
        port,
        format!("PROPPATCH /docs/temp%20file.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 207);

    let (st, _, _) = send_raw_http(
        port,
        format!("UNLOCK /docs/temp%20file.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nLock-Token: {lock_tok}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 204);

    // Wait for flush and MOVE
    let deadline = Instant::now() + Duration::from_secs(10);
    while prov.get_flush_status().is_flushing && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }

    let (st, _, _) = send_raw_http(
        port,
        format!("MOVE /docs/temp%20file.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nDestination: http://127.0.0.1:{port}/docs/renamed.bin\r\nOverwrite: T\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert!(st == 201 || st == 204);

    let (st, _, xml_bytes) = send_raw_http(
        port,
        format!("PROPFIND /docs HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nDepth: 1\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 207);
    let xml = String::from_utf8_lossy(&xml_bytes);
    assert!(xml.contains("/docs/renamed.bin"));

    // 5. GET Range partial read from encrypted chunks + limit callback triggered
    let range_start = CHUNK_SIZE + 50;
    let range_end = CHUNK_SIZE + 550;
    let (st, hdr, partial) = send_raw_http(
        port,
        format!("GET /docs/renamed.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nRange: bytes={range_start}-{range_end}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 206);
    assert!(hdr.contains(&format!("Content-Range: bytes {range_start}-{range_end}/{}", payload.len())));
    assert_eq!(partial, &payload[range_start..=range_end]);
    assert!(alert_hit.load(Ordering::SeqCst));

    // 6. Full GET after server flush + DELETE
    let (st, _, full) = send_raw_http(
        port,
        format!("GET /docs/renamed.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 200);
    assert_eq!(full, payload);

    let (st, _, _) = send_raw_http(
        port,
        format!("DELETE /docs/renamed.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_eq!(st, 204);

    srv.stop();
    let manifest = VaultManager::load_manifest(&drive, &mvk).unwrap();
    assert!(!manifest.contains_key("docs/renamed.bin"));
}
