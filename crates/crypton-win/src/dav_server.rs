use crate::dav_provider::{
    percent_decode, CryptonDAVProvider, DavItemMeta, SpoolWriter,
};
use crypton_core::Result;
use rayon::ThreadPool;
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub struct CryptonDAVServer {
    pub port: u16,
    pub provider: Arc<CryptonDAVProvider>,
    stop_flag: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl CryptonDAVServer {
    pub fn start(provider: Arc<CryptonDAVProvider>) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let prov = provider.clone();
        let stop = stop_flag.clone();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(16)
            .build()
            .map_err(|e| crypton_core::VaultError::Other(e.to_string()))?;

        let accept_thread = thread::spawn(move || {
            Self::accept_loop(listener, prov, stop, pool, port);
        });

        Ok(Self {
            port,
            provider,
            stop_flag,
            accept_thread: Some(accept_thread),
        })
    }

    fn accept_loop(
        listener: TcpListener,
        provider: Arc<CryptonDAVProvider>,
        stop: Arc<AtomicBool>,
        pool: ThreadPool,
        port: u16,
    ) {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let p = provider.clone();
                    let s = stop.clone();
                    pool.spawn(move || {
                        let _ = handle_connection(stream, &p, &s, port);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        self.provider.shutdown();
    }
}

impl Drop for CryptonDAVServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_connection(
    stream: TcpStream,
    provider: &CryptonDAVProvider,
    stop: &AtomicBool,
    port: u16,
) -> io::Result<()> {
    // Winsock accepted sockets inherit non-blocking mode (FIONBIO) from the listener.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_nodelay(true);
    let mut write_stream = stream.try_clone()?;
    let mut reader = BufReader::with_capacity(64 * 1024, stream);

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let mut req_line = String::new();
        match reader.read_line(&mut req_line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
        let trimmed = req_line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let method = parts.next().unwrap_or("").to_ascii_uppercase();
        let target = parts.next().unwrap_or("/");
        let version = parts.next().unwrap_or("HTTP/1.1");

        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let mut hline = String::new();
            if reader.read_line(&mut hline)? == 0 {
                break;
            }
            let ht = hline.trim_end_matches(['\r', '\n']);
            if ht.is_empty() {
                break;
            }
            if let Some((k, v)) = ht.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let conn_close = headers
            .get("connection")
            .map(|c| c.eq_ignore_ascii_case("close"))
            .unwrap_or_else(|| version.eq_ignore_ascii_case("HTTP/1.0"));

        // Localhost browser CSRF / DNS rebinding guard
        if is_forbidden_security(&headers, port) {
            drain_body_if_any(&mut reader, &headers)?;
            write_simple(&mut write_stream, "403 Forbidden", "text/plain", b"Forbidden", conn_close)?;
            if conn_close {
                break;
            }
            continue;
        }

        let raw_path = target.split('?').next().unwrap_or("/");
        let rel_res = CryptonDAVProvider::normalize_dav_path(raw_path);
        let rel = match rel_res {
            Ok(r) => r,
            Err(_) => {
                drain_body_if_any(&mut reader, &headers)?;
                write_simple(&mut write_stream, "403 Forbidden", "text/plain", b"Forbidden", conn_close)?;
                if conn_close {
                    break;
                }
                continue;
            }
        };

        let keep_alive = match method.as_str() {
            "OPTIONS" => {
                drain_body_if_any(&mut reader, &headers)?;
                handle_options(&mut write_stream, conn_close)?;
                !conn_close
            }
            "PROPFIND" => {
                drain_body_if_any(&mut reader, &headers)?;
                handle_propfind(&mut write_stream, provider, &rel, &headers, conn_close)?;
                !conn_close
            }
            "PROPPATCH" => {
                drain_body_if_any(&mut reader, &headers)?;
                handle_proppatch(&mut write_stream, raw_path, conn_close)?;
                !conn_close
            }
            "LOCK" => {
                drain_body_if_any(&mut reader, &headers)?;
                handle_lock(&mut write_stream, provider, &rel, conn_close)?;
                !conn_close
            }
            "UNLOCK" => {
                drain_body_if_any(&mut reader, &headers)?;
                if let Some(tok) = headers.get("lock-token") {
                    let clean_tok = tok.trim().trim_matches(['<', '>']);
                    provider.release_lock(clean_tok);
                }
                write_empty(&mut write_stream, "204 No Content", conn_close)?;
                !conn_close
            }
            "MKCOL" => {
                drain_body_if_any(&mut reader, &headers)?;
                handle_mkcol(&mut write_stream, provider, &rel, conn_close)?;
                !conn_close
            }
            "GET" | "HEAD" => {
                drain_body_if_any(&mut reader, &headers)?;
                handle_get_head(
                    &mut write_stream,
                    provider,
                    &rel,
                    &headers,
                    method == "HEAD",
                    conn_close,
                )?;
                !conn_close
            }
            "PUT" => {
                handle_put(&mut reader, &mut write_stream, provider, &rel, &headers, conn_close)?;
                !conn_close
            }
            "DELETE" => {
                drain_body_if_any(&mut reader, &headers)?;
                handle_delete(&mut write_stream, provider, &rel, conn_close)?;
                !conn_close
            }
            "MOVE" | "COPY" => {
                drain_body_if_any(&mut reader, &headers)?;
                handle_move_copy(
                    &mut write_stream,
                    provider,
                    &rel,
                    &headers,
                    method == "MOVE",
                    conn_close,
                )?;
                !conn_close
            }
            _ => {
                drain_body_if_any(&mut reader, &headers)?;
                write_simple(
                    &mut write_stream,
                    "405 Method Not Allowed",
                    "text/plain",
                    b"Method Not Allowed",
                    conn_close,
                )?;
                !conn_close
            }
        };

        if !keep_alive {
            break;
        }
    }
    let _ = write_stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn is_forbidden_security(headers: &HashMap<String, String>, port: u16) -> bool {
    for h in [
        "origin",
        "referer",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
    ] {
        if headers.get(h).is_some_and(|v| !v.is_empty()) {
            return true;
        }
    }
    if let Some(host_raw) = headers.get("host") {
        let host = host_raw.trim().to_ascii_lowercase();
        if !host.is_empty()
            && host != "127.0.0.1"
            && host != "localhost"
            && host != format!("127.0.0.1:{port}")
            && host != format!("localhost:{port}")
        {
            return true;
        }
    }
    false
}

fn drain_body_if_any<R: BufRead>(reader: &mut R, headers: &HashMap<String, String>) -> io::Result<()> {
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut sink = io::sink();
        read_chunked_into(reader, &mut |b| sink.write_all(b))?;
        return Ok(());
    }
    if let Some(len_str) = headers.get("content-length") {
        if let Ok(mut rem) = len_str.parse::<u64>() {
            let mut buf = [0u8; 8192];
            while rem > 0 {
                let to_read = (rem as usize).min(buf.len());
                let n = reader.read(&mut buf[..to_read])?;
                if n == 0 {
                    break;
                }
                rem -= n as u64;
            }
        }
    }
    Ok(())
}

fn handle_options<W: Write>(out: &mut W, conn_close: bool) -> io::Result<()> {
    let conn = if conn_close { "close" } else { "keep-alive" };
    write!(
        out,
        "HTTP/1.1 200 OK\r\n\
         DAV: 1, 2\r\n\
         Allow: OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MOVE, COPY, LOCK, UNLOCK\r\n\
         MS-Author-Via: DAV\r\n\
         Accept-Ranges: bytes\r\n\
         Content-Length: 0\r\n\
         Connection: {conn}\r\n\r\n"
    )?;
    out.flush()
}

fn handle_propfind<W: Write>(
    out: &mut W,
    provider: &CryptonDAVProvider,
    rel: &str,
    headers: &HashMap<String, String>,
    conn_close: bool,
) -> io::Result<()> {
    let Some(item) = provider.stat_item(rel) else {
        return write_simple(out, "404 Not Found", "text/plain", b"Not Found", conn_close);
    };

    let depth = headers
        .get("depth")
        .map(|d| d.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "1".to_string());

    let mut items = vec![item.clone()];
    if item.is_dir && depth != "0" {
        items.extend(provider.list_children(rel));
    }

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    for entry in items {
        append_propfind_response(&mut xml, &entry);
    }
    xml.push_str("</D:multistatus>\n");

    write_simple(
        out,
        "207 Multi-Status",
        "application/xml; charset=utf-8",
        xml.as_bytes(),
        conn_close,
    )
}

fn append_propfind_response(xml: &mut String, entry: &DavItemMeta) {
    let href = if entry.rel_path.is_empty() {
        "/".to_string()
    } else if entry.is_dir {
        format!("/{}/", percent_encode_path(&entry.rel_path))
    } else {
        format!("/{}", percent_encode_path(&entry.rel_path))
    };
    let display = if entry.name.is_empty() {
        "Crypton Vault"
    } else {
        &entry.name
    };
    let http_date = format_http_date(entry.mtime);
    let iso_date = format_iso8601(entry.mtime);

    xml.push_str("<D:response>\n<D:href>");
    xml.push_str(&xml_escape(&href));
    xml.push_str("</D:href>\n<D:propstat>\n<D:prop>\n<D:displayname>");
    xml.push_str(&xml_escape(display));
    xml.push_str("</D:displayname>\n<D:creationdate>");
    xml.push_str(&iso_date);
    xml.push_str("</D:creationdate>\n<D:getlastmodified>");
    xml.push_str(&http_date);
    xml.push_str("</D:getlastmodified>\n<D:getetag>");
    xml.push_str(&xml_escape(&entry.etag));
    xml.push_str("</D:getetag>\n");
    if entry.is_dir {
        xml.push_str("<D:resourcetype><D:collection/></D:resourcetype>\n");
    } else {
        xml.push_str("<D:resourcetype/>\n<D:getcontentlength>");
        xml.push_str(&entry.size.to_string());
        xml.push_str("</D:getcontentlength>\n<D:getcontenttype>");
        xml.push_str(&xml_escape(&entry.content_type));
        xml.push_str("</D:getcontenttype>\n");
    }
    xml.push_str(
        "<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>\n",
    );
    xml.push_str("</D:prop>\n<D:status>HTTP/1.1 200 OK</D:status>\n</D:propstat>\n</D:response>\n");
}

fn handle_proppatch<W: Write>(out: &mut W, raw_path: &str, conn_close: bool) -> io::Result<()> {
    let href = if raw_path.is_empty() { "/" } else { raw_path };
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:multistatus xmlns:D=\"DAV:\"><D:response>\n\
         <D:href>{}</D:href>\n\
         <D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat>\n\
         </D:response></D:multistatus>\n",
        xml_escape(href)
    );
    write_simple(
        out,
        "207 Multi-Status",
        "application/xml; charset=utf-8",
        body.as_bytes(),
        conn_close,
    )
}

fn handle_lock<W: Write>(
    out: &mut W,
    provider: &CryptonDAVProvider,
    rel: &str,
    conn_close: bool,
) -> io::Result<()> {
    if provider.is_read_only() {
        return write_simple(out, "403 Forbidden", "text/plain", b"Read-Only Vault", conn_close);
    }
    let token = provider.acquire_lock(rel);
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock>\n\
         <D:locktype><D:write/></D:locktype>\n\
         <D:lockscope><D:exclusive/></D:lockscope>\n\
         <D:depth>0</D:depth>\n\
         <D:timeout>Second-600</D:timeout>\n\
         <D:locktoken><D:href>{token}</D:href></D:locktoken>\n\
         </D:activelock></D:lockdiscovery></D:prop>\n"
    );
    let conn = if conn_close { "close" } else { "keep-alive" };
    write!(
        out,
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/xml; charset=utf-8\r\n\
         Lock-Token: <{token}>\r\n\
         Content-Length: {}\r\n\
         Connection: {conn}\r\n\r\n",
        xml.len()
    )?;
    out.write_all(xml.as_bytes())?;
    out.flush()
}

fn handle_mkcol<W: Write>(
    out: &mut W,
    provider: &CryptonDAVProvider,
    rel: &str,
    conn_close: bool,
) -> io::Result<()> {
    if provider.is_read_only() {
        return write_simple(out, "403 Forbidden", "text/plain", b"Read-Only", conn_close);
    }
    if rel.is_empty() || provider.stat_item(rel).is_some() {
        return write_simple(
            out,
            "405 Method Not Allowed",
            "text/plain",
            b"Already exists",
            conn_close,
        );
    }
    match provider.create_dir(rel) {
        Ok(()) => write_empty(out, "201 Created", conn_close),
        Err(_) => write_simple(out, "500 Internal Server Error", "text/plain", b"MKCOL failed", conn_close),
    }
}

fn handle_get_head<W: Write>(
    out: &mut W,
    provider: &CryptonDAVProvider,
    rel: &str,
    headers: &HashMap<String, String>,
    is_head: bool,
    conn_close: bool,
) -> io::Result<()> {
    if let Some(meta) = provider.stat_item(rel) {
        if meta.is_dir {
            let listing = format!("Crypton Vault Directory: /{}", meta.rel_path);
            let bytes = listing.as_bytes();
            return write_head_or_body(out, "200 OK", "text/plain; charset=utf-8", bytes.len() as u64, is_head, bytes, conn_close);
        }
    }

    let opened = match provider.open_reader(rel, !is_head) {
        Ok(Some(v)) => v,
        Ok(None) => return write_simple(out, "404 Not Found", "text/plain", b"Not Found", conn_close),
        Err(_) => return write_simple(out, "500 Internal Server Error", "text/plain", b"Read error", conn_close),
    };
    let (meta, mut src) = opened;
    let total = meta.size;
    let conn = if conn_close { "close" } else { "keep-alive" };

    let range_opt = headers.get("range").and_then(|r| parse_byte_range(r, total));
    let (status_line, start, length, content_range_hdr) = match range_opt {
        Some(Ok((s, e))) => {
            let len = e - s + 1;
            (
                "206 Partial Content",
                s,
                len,
                Some(format!("Content-Range: bytes {s}-{e}/{total}\r\n")),
            )
        }
        Some(Err(())) => {
            write!(
                out,
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: {conn}\r\n\r\n"
            )?;
            return out.flush();
        }
        None => ("200 OK", 0, total, None),
    };

    let last_mod = format_http_date(meta.mtime);
    write!(
        out,
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {length}\r\n\
         Accept-Ranges: bytes\r\n\
         ETag: {}\r\n\
         Last-Modified: {last_mod}\r\n\
         {}\
         Connection: {conn}\r\n\r\n",
        meta.content_type,
        meta.etag,
        content_range_hdr.unwrap_or_default()
    )?;
    if is_head || length == 0 {
        return out.flush();
    }

    src.seek_to(start)?;
    let mut rem = length;
    let mut buf = vec![0u8; 64 * 1024];
    let mut bw = BufWriter::with_capacity(64 * 1024, out);
    while rem > 0 {
        let want = (rem as usize).min(buf.len());
        let n = src.read_chunk(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        bw.write_all(&buf[..n])?;
        rem -= n as u64;
    }
    bw.flush()
}

fn handle_put<R: BufRead, W: Write>(
    reader: &mut R,
    out: &mut W,
    provider: &CryptonDAVProvider,
    rel: &str,
    headers: &HashMap<String, String>,
    conn_close: bool,
) -> io::Result<()> {
    if provider.is_read_only() || rel.is_empty() {
        drain_body_if_any(reader, headers)?;
        return write_simple(out, "403 Forbidden", "text/plain", b"Read-Only Vault", conn_close);
    }
    if headers
        .get("expect")
        .is_some_and(|e| e.to_ascii_lowercase().contains("100-continue"))
    {
        out.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        out.flush()?;
    }

    let existed = provider.stat_item(rel).is_some();
    let mut spool = SpoolWriter::new(provider.ram_limit(), provider.temp_dir());

    let read_res = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked_into(reader, &mut |chunk| spool.write_bytes(chunk))
    } else if let Some(len_str) = headers.get("content-length") {
        let mut rem: u64 = len_str.parse().unwrap_or(0);
        let mut buf = vec![0u8; 64 * 1024];
        let mut res = Ok(());
        while rem > 0 {
            let want = (rem as usize).min(buf.len());
            match reader.read(&mut buf[..want]) {
                Ok(0) => {
                    res = Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF during PUT"));
                    break;
                }
                Ok(n) => {
                    if let Err(e) = spool.write_bytes(&buf[..n]) {
                        res = Err(e);
                        break;
                    }
                    rem -= n as u64;
                }
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        res
    } else {
        Ok(())
    };

    if let Err(_) = read_res {
        spool.abort();
        return write_simple(
            out,
            "400 Bad Request",
            "text/plain",
            b"Incomplete PUT body",
            true,
        );
    }

    let finished = match spool.finish() {
        Ok(f) => f,
        Err(_) => {
            return write_simple(
                out,
                "500 Internal Server Error",
                "text/plain",
                b"Spool failed",
                conn_close,
            )
        }
    };

    match provider.commit_write(rel, finished) {
        Ok(()) => write_empty(
            out,
            if existed { "204 No Content" } else { "201 Created" },
            conn_close,
        ),
        Err(_) => write_simple(
            out,
            "403 Forbidden",
            "text/plain",
            b"Write rejected",
            conn_close,
        ),
    }
}

fn handle_delete<W: Write>(
    out: &mut W,
    provider: &CryptonDAVProvider,
    rel: &str,
    conn_close: bool,
) -> io::Result<()> {
    if provider.is_read_only() || rel.is_empty() {
        return write_simple(out, "403 Forbidden", "text/plain", b"Read-Only Vault", conn_close);
    }
    if provider.stat_item(rel).is_none() {
        return write_simple(out, "404 Not Found", "text/plain", b"Not Found", conn_close);
    }
    match provider.delete_path(rel) {
        Ok(_) => write_empty(out, "204 No Content", conn_close),
        Err(_) => write_simple(out, "500 Internal Server Error", "text/plain", b"Delete failed", conn_close),
    }
}

fn handle_move_copy<W: Write>(
    out: &mut W,
    provider: &CryptonDAVProvider,
    src_rel: &str,
    headers: &HashMap<String, String>,
    is_move: bool,
    conn_close: bool,
) -> io::Result<()> {
    if provider.is_read_only() || src_rel.is_empty() {
        return write_simple(out, "403 Forbidden", "text/plain", b"Read-Only Vault", conn_close);
    }
    if provider.stat_item(src_rel).is_none() {
        return write_simple(out, "404 Not Found", "text/plain", b"Source missing", conn_close);
    }
    let Some(dest_hdr) = headers.get("destination") else {
        return write_simple(out, "400 Bad Request", "text/plain", b"Missing Destination", conn_close);
    };
    let dest_rel = match extract_destination_rel(dest_hdr) {
        Ok(r) if !r.is_empty() => r,
        _ => return write_simple(out, "403 Forbidden", "text/plain", b"Invalid Destination", conn_close),
    };
    let overwrite = headers
        .get("overwrite")
        .map(|v| !v.trim().eq_ignore_ascii_case("F"))
        .unwrap_or(true);
    let dest_existed = provider.stat_item(&dest_rel).is_some();
    if dest_existed && !overwrite {
        return write_simple(
            out,
            "412 Precondition Failed",
            "text/plain",
            b"Destination exists",
            conn_close,
        );
    }

    let res = if is_move {
        provider.move_path(src_rel, &dest_rel)
    } else {
        provider.copy_path(src_rel, &dest_rel)
    };

    match res {
        Ok(()) => write_empty(
            out,
            if dest_existed { "204 No Content" } else { "201 Created" },
            conn_close,
        ),
        Err(_) => write_simple(
            out,
            "412 Precondition Failed",
            "text/plain",
            b"Move/Copy failed",
            conn_close,
        ),
    }
}

fn extract_destination_rel(dest: &str) -> crypton_core::Result<String> {
    let trimmed = dest.trim();
    let path_part = if let Some(after_scheme) = trimmed.strip_prefix("http://").or_else(|| trimmed.strip_prefix("https://")) {
        match after_scheme.find('/') {
            Some(idx) => &after_scheme[idx..],
            None => "/",
        }
    } else {
        trimmed
    };
    CryptonDAVProvider::normalize_dav_path(path_part)
}

fn parse_byte_range(hdr: &str, total: u64) -> Option<std::result::Result<(u64, u64), ()>> {
    let rest = hdr.trim().strip_prefix("bytes=")?;
    let part = rest.split(',').next()?.trim();
    let (s_str, e_str) = part.split_once('-')?;
    if total == 0 {
        return Some(Err(()));
    }
    if s_str.is_empty() {
        let suffix: u64 = e_str.parse().ok()?;
        if suffix == 0 {
            return Some(Err(()));
        }
        let start = total.saturating_sub(suffix);
        return Some(Ok((start, total - 1)));
    }
    let start: u64 = s_str.parse().ok()?;
    if start >= total {
        return Some(Err(()));
    }
    let end = if e_str.is_empty() {
        total - 1
    } else {
        let parsed: u64 = e_str.parse().ok()?;
        if parsed < start {
            return Some(Err(()));
        }
        parsed.min(total - 1)
    };
    Some(Ok((start, end)))
}

fn read_chunked_into<R: BufRead, F: FnMut(&[u8]) -> io::Result<()>>(
    reader: &mut R,
    on_chunk: &mut F,
) -> io::Result<()> {
    loop {
        let mut sz_line = String::new();
        if reader.read_line(&mut sz_line)? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF in chunk size"));
        }
        let hex_part = sz_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid chunk size"))?;
        if chunk_len == 0 {
            loop {
                let mut tr = String::new();
                if reader.read_line(&mut tr)? == 0 || tr.trim().is_empty() {
                    break;
                }
            }
            return Ok(());
        }
        let mut rem = chunk_len;
        let mut buf = [0u8; 16384];
        while rem > 0 {
            let want = rem.min(buf.len());
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF in chunk payload"));
            }
            on_chunk(&buf[..n])?;
            rem -= n;
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
}

fn write_head_or_body<W: Write>(
    out: &mut W,
    status: &str,
    ctype: &str,
    len: u64,
    is_head: bool,
    body: &[u8],
    conn_close: bool,
) -> io::Result<()> {
    let conn = if conn_close { "close" } else { "keep-alive" };
    write!(
        out,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len}\r\nConnection: {conn}\r\n\r\n"
    )?;
    if !is_head {
        out.write_all(body)?;
    }
    out.flush()
}

fn write_simple<W: Write>(
    out: &mut W,
    status: &str,
    ctype: &str,
    body: &[u8],
    conn_close: bool,
) -> io::Result<()> {
    write_head_or_body(out, status, ctype, body.len() as u64, false, body, conn_close)
}

fn write_empty<W: Write>(out: &mut W, status: &str, conn_close: bool) -> io::Result<()> {
    let conn = if conn_close { "close" } else { "keep-alive" };
    write!(out, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: {conn}\r\n\r\n")?;
    out.flush()
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn percent_encode_path(rel: &str) -> String {
    let _ = percent_decode;
    let mut out = String::with_capacity(rel.len());
    for b in rel.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(*b as char)
            }
            byte => {
                out.push('%');
                out.push_str(&format!("{byte:02X}"));
            }
        }
    }
    out
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

fn format_http_date(epoch_secs: f64) -> String {
    let secs = epoch_secs.max(0.0) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let wday = ((days + 4).rem_euclid(7)) as usize; // 1970-01-01 was Thursday (4)
    let wdays = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, mon, d) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        wdays[wday],
        d,
        months[(mon as usize).saturating_sub(1).min(11)],
        y,
        h,
        m,
        s
    )
}

fn format_iso8601(epoch_secs: f64) -> String {
    let secs = epoch_secs.max(0.0) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, mon, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        mon,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}
