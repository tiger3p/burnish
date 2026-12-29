//! P2 High-Concurrency HTTP/1.1 Keep-Alive Load Generator & Streaming Bulk Ingester.
//! Zero external crates; compiles with `rustc -O`.
//! Eliminates client-side bottleneck & Coordinated Omission for fair Burnish vs ES 9.5.6 benchmarks.

use std::env;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct HttpConn {
    addr: String,
    stream: Option<TcpStream>,
    buf: Vec<u8>,
}

impl HttpConn {
    fn new(addr: String) -> Self {
        Self {
            addr,
            stream: None,
            buf: Vec::with_capacity(65536),
        }
    }

    fn ensure_connected(&mut self) -> Result<(), String> {
        if self.stream.is_none() {
            let s = TcpStream::connect(&self.addr).map_err(|e| format!("connect: {}", e))?;
            s.set_nodelay(true).ok();
            s.set_read_timeout(Some(Duration::from_secs(120))).ok();
            s.set_write_timeout(Some(Duration::from_secs(120))).ok();
            self.stream = Some(s);
        }
        Ok(())
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        for attempt in 0..2 {
            self.ensure_connected()?;
            let req_hdr = format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                method, path, self.addr, content_type, body.len()
            );
            let res = {
                let s = self.stream.as_mut().unwrap();
                s.write_all(req_hdr.as_bytes())
                    .and_then(|_| {
                        if !body.is_empty() {
                            s.write_all(body)
                        } else {
                            Ok(())
                        }
                    })
                    .and_then(|_| read_http_response(s, &mut self.buf))
            };
            match res {
                Ok((status, resp_body, close)) => {
                    if close {
                        self.stream = None;
                    }
                    return Ok((status, resp_body));
                }
                Err(e) => {
                    self.stream = None;
                    if attempt == 1 {
                        return Err(e.to_string());
                    }
                }
            }
        }
        Err("unreachable".to_string())
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_http_response(stream: &mut TcpStream, tmp: &mut Vec<u8>) -> std::io::Result<(u16, Vec<u8>, bool)> {
    tmp.clear();
    let mut chunk = [0u8; 16384];
    let hdr_end = loop {
        if let Some(pos) = find_subslice(tmp, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof before headers"));
        }
        tmp.extend_from_slice(&chunk[..n]);
    };

    let hdr_str = std::str::from_utf8(&tmp[..hdr_end - 4])
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "utf8 hdr"))?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut close = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_ascii_lowercase();
            if kl == "content-length" {
                content_length = vl.parse().ok();
            } else if kl == "transfer-encoding" && vl.contains("chunked") {
                chunked = true;
            } else if kl == "connection" && vl.contains("close") {
                close = true;
            }
        }
    }

    if let Some(cl) = content_length {
        let total_needed = hdr_end + cl;
        while tmp.len() < total_needed {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof in body"));
            }
            tmp.extend_from_slice(&chunk[..n]);
        }
        let body = tmp[hdr_end..total_needed].to_vec();
        Ok((status, body, close))
    } else if chunked {
        let mut out = Vec::new();
        let mut pos = hdr_end;
        loop {
            while find_subslice(&tmp[pos..], b"\r\n").is_none() {
                let n = stream.read(&mut chunk)?;
                if n == 0 {
                    return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof in chunk size"));
                }
                tmp.extend_from_slice(&chunk[..n]);
            }
            let rel = find_subslice(&tmp[pos..], b"\r\n").unwrap();
            let sz_line = std::str::from_utf8(&tmp[pos..pos + rel]).unwrap_or("0");
            let sz_hex = sz_line.split(';').next().unwrap_or("0").trim();
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
            pos += rel + 2;
            if sz == 0 {
                // Consume trailing \r\n (or trailers + \r\n)
                while find_subslice(&tmp[pos..], b"\r\n").is_none() && tmp.len() < pos + 2 {
                    let n = stream.read(&mut chunk)?;
                    if n == 0 {
                        break;
                    }
                    tmp.extend_from_slice(&chunk[..n]);
                }
                break;
            }
            while tmp.len() < pos + sz + 2 {
                let n = stream.read(&mut chunk)?;
                if n == 0 {
                    return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof in chunk data"));
                }
                tmp.extend_from_slice(&chunk[..n]);
            }
            out.extend_from_slice(&tmp[pos..pos + sz]);
            pos += sz + 2;
        }
        Ok((status, out, close))
    } else {
        // Read until EOF
        loop {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            tmp.extend_from_slice(&chunk[..n]);
        }
        Ok((status, tmp[hdr_end..].to_vec(), true))
    }
}

fn json_escape_into(dst: &mut Vec<u8>, src: &[u8]) {
    for &b in src {
        match b {
            b'"' => dst.extend_from_slice(b"\\\""),
            b'\\' => dst.extend_from_slice(b"\\\\"),
            b'\n' => dst.extend_from_slice(b"\\n"),
            b'\r' => dst.extend_from_slice(b"\\r"),
            b'\t' => dst.extend_from_slice(b"\\t"),
            0x00..=0x1f => {
                let hex = format!("\\u{:04x}", b);
                dst.extend_from_slice(hex.as_bytes());
            }
            _ => dst.push(b),
        }
    }
}

fn percentile(sorted: &[u64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64) * p).ceil() as usize;
    let i = idx.saturating_sub(1).min(sorted.len() - 1);
    (sorted[i] as f64) / 1000.0
}

fn run_bench(args: &[String]) {
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 9200;
    let mut path = "/_search".to_string();
    let mut body_file = String::new();
    let mut concurrency: usize = 1;
    let mut warmup: usize = 50;
    let mut samples: usize = 2000;
    let mut rate_qps: f64 = 0.0;
    let mut duration_s: f64 = 0.0;
    let mut method = "POST".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => { i += 1; host = args[i].clone(); }
            "--port" => { i += 1; port = args[i].parse().unwrap(); }
            "--path" => { i += 1; path = args[i].clone(); }
            "--method" => { i += 1; method = args[i].clone(); }
            "--body-file" => { i += 1; body_file = args[i].clone(); }
            "--concurrency" => { i += 1; concurrency = args[i].parse().unwrap(); }
            "--warmup" => { i += 1; warmup = args[i].parse().unwrap(); }
            "--samples" => { i += 1; samples = args[i].parse().unwrap(); }
            "--rate" => { i += 1; rate_qps = args[i].parse().unwrap(); }
            "--duration-s" => { i += 1; duration_s = args[i].parse().unwrap(); }
            _ => {}
        }
        i += 1;
    }

    let body = if body_file.is_empty() {
        Vec::new()
    } else {
        std::fs::read(&body_file).expect("read body_file")
    };
    let addr = format!("{}:{}", host, port);

    // Cold single request + capture sample response
    let mut cold_conn = HttpConn::new(addr.clone());
    let c0 = Instant::now();
    let (cold_status, cold_body) = cold_conn
        .request(&method, &path, "application/json", &body)
        .unwrap_or((0, Vec::new()));
    let cold_us = c0.elapsed().as_nanos() as u64 / 1000;

    // Warmup
    for _ in 0..warmup {
        let _ = cold_conn.request(&method, &path, "application/json", &body);
    }
    drop(cold_conn);

    let latencies = Arc::new(Mutex::new(Vec::<u64>::with_capacity(samples.max(4096))));
    let queue_delays = Arc::new(Mutex::new(Vec::<u64>::new()));
    let ok_cnt = Arc::new(AtomicU64::new(0));
    let err_cnt = Arc::new(AtomicU64::new(0));
    let non200_cnt = Arc::new(AtomicU64::new(0));
    let body_arc = Arc::new(body);
    let path_arc = Arc::new(path);
    let method_arc = Arc::new(method);

    let t_start = Instant::now();
    if rate_qps > 0.0 && duration_s > 0.0 {
        // Open-loop paced arrivals across `concurrency` workers (no Coordinated Omission!)
        let total_planned = (rate_qps * duration_s).round() as u64;
        let next_idx = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::new();
        for _ in 0..concurrency {
            let addr_c = addr.clone();
            let path_c = path_arc.clone();
            let method_c = method_arc.clone();
            let body_c = body_arc.clone();
            let lats = latencies.clone();
            let qds = queue_delays.clone();
            let ok = ok_cnt.clone();
            let err = err_cnt.clone();
            let n200 = non200_cnt.clone();
            let idx = next_idx.clone();
            handles.push(thread::spawn(move || {
                let mut conn = HttpConn::new(addr_c);
                let mut local_lat = Vec::with_capacity(1024);
                let mut local_qd = Vec::with_capacity(1024);
                loop {
                    let k = idx.fetch_add(1, Ordering::Relaxed);
                    if k >= total_planned {
                        break;
                    }
                    let due_ns = ((k as f64) * 1e9 / rate_qps) as u128;
                    loop {
                        let now_ns = t_start.elapsed().as_nanos();
                        if now_ns >= due_ns {
                            break;
                        }
                        let rem = due_ns - now_ns;
                        if rem > 1_500_000 {
                            thread::sleep(Duration::from_nanos(((rem - 500_000) / 2).min(1_000_000) as u64));
                        } else if rem > 200_000 {
                            thread::sleep(Duration::from_micros(50));
                        } else {
                            thread::yield_now();
                        }
                    }
                    let sent_ns = t_start.elapsed().as_nanos();
                    let qd_ns = sent_ns.saturating_sub(due_ns) as u64;
                    match conn.request(&method_c, &path_c, "application/json", &body_c) {
                        Ok((st, _)) => {
                            let done_ns = t_start.elapsed().as_nanos();
                            let total_ns = done_ns.saturating_sub(due_ns) as u64;
                            if st == 200 {
                                ok.fetch_add(1, Ordering::Relaxed);
                                local_lat.push(total_ns);
                                local_qd.push(qd_ns);
                            } else {
                                n200.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            err.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                lats.lock().unwrap().extend_from_slice(&local_lat);
                qds.lock().unwrap().extend_from_slice(&local_qd);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    } else {
        // Closed-loop exact sample count across `concurrency` workers
        let remaining = Arc::new(AtomicUsize::new(samples));
        let mut handles = Vec::new();
        for _ in 0..concurrency {
            let addr_c = addr.clone();
            let path_c = path_arc.clone();
            let method_c = method_arc.clone();
            let body_c = body_arc.clone();
            let lats = latencies.clone();
            let ok = ok_cnt.clone();
            let err = err_cnt.clone();
            let n200 = non200_cnt.clone();
            let rem = remaining.clone();
            handles.push(thread::spawn(move || {
                let mut conn = HttpConn::new(addr_c);
                let mut local_lat = Vec::with_capacity(samples / concurrency + 64);
                loop {
                    let prev = rem.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                        if v == 0 { None } else { Some(v - 1) }
                    });
                    if prev.is_err() {
                        break;
                    }
                    let s0 = Instant::now();
                    match conn.request(&method_c, &path_c, "application/json", &body_c) {
                        Ok((st, _)) => {
                            let dt = s0.elapsed().as_nanos() as u64;
                            if st == 200 {
                                ok.fetch_add(1, Ordering::Relaxed);
                                local_lat.push(dt);
                            } else {
                                n200.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            err.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                lats.lock().unwrap().extend_from_slice(&local_lat);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    let elapsed_s = t_start.elapsed().as_secs_f64();
    let mut lats = latencies.lock().unwrap();
    lats.sort_unstable();
    let mut qds = queue_delays.lock().unwrap();
    qds.sort_unstable();

    let ok = ok_cnt.load(Ordering::Relaxed);
    let errs = err_cnt.load(Ordering::Relaxed);
    let n200 = non200_cnt.load(Ordering::Relaxed);
    let mean_us = if lats.is_empty() {
        0.0
    } else {
        let sum: u128 = lats.iter().map(|&x| x as u128).sum();
        (sum as f64) / (lats.len() as f64) / 1000.0
    };
    let qps = if elapsed_s > 0.0 { (ok as f64) / elapsed_s } else { 0.0 };

    let sample_str = String::from_utf8_lossy(&cold_body);
    let trunc_len = sample_str.len().min(4096);
    let mut escaped_sample = Vec::new();
    json_escape_into(&mut escaped_sample, &sample_str.as_bytes()[..trunc_len]);
    let escaped_s = String::from_utf8_lossy(&escaped_sample);

    println!(
        "{{\"cold_status\":{},\"cold_us\":{},\"concurrency\":{},\"ok\":{},\"errors\":{},\"non_200\":{},\"elapsed_s\":{:.4},\"qps\":{:.2},\"p50_us\":{:.1},\"p90_us\":{:.1},\"p95_us\":{:.1},\"p99_us\":{:.1},\"p999_us\":{:.1},\"max_us\":{:.1},\"mean_us\":{:.1},\"queue_p99_us\":{:.1},\"sample_response\":\"{}\"}}",
        cold_status,
        cold_us,
        concurrency,
        ok,
        errs,
        n200,
        elapsed_s,
        qps,
        percentile(&lats, 0.50),
        percentile(&lats, 0.90),
        percentile(&lats, 0.95),
        percentile(&lats, 0.99),
        percentile(&lats, 0.999),
        percentile(&lats, 1.00),
        mean_us,
        percentile(&qds, 0.99),
        escaped_s
    );
}

fn run_bulk(args: &[String]) {
    let mut engine = "es".to_string();
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 19200;
    let mut articles_bin = "/tmp/p1_core_articles/articles.bin".to_string();
    let mut max_docs: usize = 127284;
    let mut batch_bytes: usize = 8 * 1024 * 1024;
    let mut concurrency: usize = 4;
    let mut index_name = "articles".to_string();
    let mut overlap_qps: f64 = 0.0;
    let mut probe_body_file = String::new();
    let mut probe_path = String::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--engine" => { i += 1; engine = args[i].clone(); }
            "--host" => { i += 1; host = args[i].clone(); }
            "--port" => { i += 1; port = args[i].parse().unwrap(); }
            "--articles-bin" => { i += 1; articles_bin = args[i].clone(); }
            "--docs" => { i += 1; max_docs = args[i].parse().unwrap(); }
            "--batch-bytes" => { i += 1; batch_bytes = args[i].parse().unwrap(); }
            "--concurrency" => { i += 1; concurrency = args[i].parse().unwrap(); }
            "--index" => { i += 1; index_name = args[i].clone(); }
            "--overlap-qps" => { i += 1; overlap_qps = args[i].parse().unwrap(); }
            "--probe-body-file" => { i += 1; probe_body_file = args[i].clone(); }
            "--probe-path" => { i += 1; probe_path = args[i].clone(); }
            _ => {}
        }
        i += 1;
    }

    let addr = format!("{}:{}", host, port);
    let t_start = Instant::now();
    let done_flag = Arc::new(AtomicBool::new(false));
    let first_searchable_ms = Arc::new(AtomicU64::new(0));

    // Optional background probe for first_searchable_ms + optional overlap search load
    let probe_body = if !probe_body_file.is_empty() {
        std::fs::read(&probe_body_file).unwrap_or_default()
    } else {
        Vec::new()
    };

    let overlap_lats = Arc::new(Mutex::new(Vec::<u64>::new()));
    let overlap_ok = Arc::new(AtomicU64::new(0));
    let overlap_err = Arc::new(AtomicU64::new(0));

    let probe_handle = if !probe_path.is_empty() && !probe_body.is_empty() {
        let addr_p = addr.clone();
        let pp = probe_path.clone();
        let pb = probe_body.clone();
        let df = done_flag.clone();
        let fs_ms = first_searchable_ms.clone();
        let ol_lats = overlap_lats.clone();
        let ol_ok = overlap_ok.clone();
        let ol_err = overlap_err.clone();
        let eng_p = engine.clone();
        Some(thread::spawn(move || {
            let mut conn = HttpConn::new(addr_p);
            let mut local_lats = Vec::new();
            let interval = if overlap_qps > 0.0 {
                Duration::from_secs_f64(1.0 / overlap_qps)
            } else {
                Duration::from_millis(200)
            };
            let mut next_tick = Instant::now() + Duration::from_millis(100);
            while !df.load(Ordering::Relaxed) {
                let now = Instant::now();
                if now < next_tick {
                    thread::sleep(next_tick - now);
                }
                if df.load(Ordering::Relaxed) {
                    break;
                }
                let q0 = Instant::now();
                match conn.request("POST", &pp, "application/json", &pb) {
                    Ok((200, resp)) => {
                        let dt = q0.elapsed().as_nanos() as u64;
                        if overlap_qps > 0.0 {
                            ol_ok.fetch_add(1, Ordering::Relaxed);
                            local_lats.push(dt);
                        }
                        if fs_ms.load(Ordering::Relaxed) == 0 {
                            let s = String::from_utf8_lossy(&resp);
                            let has_hit = if eng_p == "es" {
                                !s.contains("\"value\":0") && s.contains("\"hits\":[{")
                            } else {
                                s.contains("\"hits\":[{") || s.contains("\"items\":[{")
                            };
                            if has_hit {
                                fs_ms.store(t_start.elapsed().as_millis() as u64, Ordering::Relaxed);
                            }
                        }
                    }
                    _ => {
                        if overlap_qps > 0.0 {
                            ol_err.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                next_tick += interval;
                let now2 = Instant::now();
                if next_tick < now2 {
                    next_tick = now2;
                }
            }
            ol_lats.lock().unwrap().extend_from_slice(&local_lats);
        }))
    } else {
        None
    };

    // Bounded channel (capacity = concurrency * 2) from streaming binary reader to HTTP workers
    let (tx, rx) = std::sync::mpsc::sync_channel::<(Vec<u8>, usize)>(concurrency * 2);
    let rx_shared = Arc::new(Mutex::new(rx));
    let docs_ok = Arc::new(AtomicU64::new(0));
    let batches_ok = Arc::new(AtomicU64::new(0));
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let err_cnt = Arc::new(AtomicU64::new(0));
    let first_err = Arc::new(Mutex::new(String::new()));

    let mut worker_handles = Vec::new();
    for _ in 0..concurrency {
        let rx_c = rx_shared.clone();
        let addr_c = addr.clone();
        let eng_c = engine.clone();
        let dok = docs_ok.clone();
        let bok = batches_ok.clone();
        let bsent = bytes_sent.clone();
        let ec = err_cnt.clone();
        let fe = first_err.clone();
        worker_handles.push(thread::spawn(move || {
            let mut conn = HttpConn::new(addr_c);
            let path = if eng_c == "es" { "/_bulk" } else { "/v1/bulk" };
            let ct = "application/x-ndjson";
            loop {
                let item = {
                    let guard = rx_c.lock().unwrap();
                    guard.recv()
                };
                let (payload, n_docs) = match item {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let plen = payload.len() as u64;
                match conn.request("POST", path, ct, &payload) {
                    Ok((st, resp)) => {
                        let bad = if eng_c == "es" {
                            st != 200 || resp.windows(13).any(|w| w == b"\"errors\":true")
                        } else {
                            st != 200
                        };
                        if bad {
                            ec.fetch_add(1, Ordering::Relaxed);
                            let mut g = fe.lock().unwrap();
                            if g.is_empty() {
                                *g = format!("HTTP {} {}", st, String::from_utf8_lossy(&resp[..resp.len().min(300)]));
                            }
                        } else {
                            dok.fetch_add(n_docs as u64, Ordering::Relaxed);
                            bok.fetch_add(1, Ordering::Relaxed);
                            bsent.fetch_add(plen, Ordering::Relaxed);
                        }
                    }
                    Err(e) => {
                        ec.fetch_add(1, Ordering::Relaxed);
                        let mut g = fe.lock().unwrap();
                        if g.is_empty() {
                            *g = e;
                        }
                    }
                }
            }
        }));
    }

    // Stream articles.bin and assemble NDJSON batches
    let file = File::open(&articles_bin).expect("open articles.bin");
    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, file);
    let mut hdr = [0u8; 32];
    let mut text_buf = Vec::with_capacity(1 << 20);
    let mut batch = Vec::with_capacity(batch_bytes + 512 * 1024);
    let mut batch_docs = 0usize;

    for _ in 0..max_docs {
        reader.read_exact(&mut hdr).expect("read hdr");
        let doc_id = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let tb = i64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let ua = i64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let t_len = u32::from_le_bytes(hdr[24..28].try_into().unwrap()) as usize;
        let b_len = u32::from_le_bytes(hdr[28..32].try_into().unwrap()) as usize;
        text_buf.resize(t_len + b_len, 0);
        reader.read_exact(&mut text_buf).expect("read text");

        let title = &text_buf[..t_len];
        let body = &text_buf[t_len..];

        if engine == "es" {
            let meta = format!("{{\"index\":{{\"_index\":\"{}\",\"_id\":\"{}\"}}}}\n", index_name, doc_id);
            batch.extend_from_slice(meta.as_bytes());
            let head = format!("{{\"doc_id\":{},\"text_bytes\":{},\"updated_at\":{},\"title\":\"", doc_id, tb, ua);
            batch.extend_from_slice(head.as_bytes());
            json_escape_into(&mut batch, title);
            batch.extend_from_slice(b"\",\"body\":\"");
            json_escape_into(&mut batch, body);
            batch.extend_from_slice(b"\"}\n");
        } else {
            let head = format!(
                "{{\"op\":\"put\",\"kind\":\"{}\",\"key\":\"{}\",\"fields\":{{\"doc_id\":{},\"text_bytes\":{},\"updated_at\":{},\"title\":\"",
                index_name, doc_id, doc_id, tb, ua
            );
            batch.extend_from_slice(head.as_bytes());
            json_escape_into(&mut batch, title);
            batch.extend_from_slice(b"\",\"body\":\"");
            json_escape_into(&mut batch, body);
            batch.extend_from_slice(b"\"}}\n");
        }
        batch_docs += 1;

        if batch.len() >= batch_bytes {
            let out = std::mem::replace(&mut batch, Vec::with_capacity(batch_bytes + 512 * 1024));
            tx.send((out, batch_docs)).unwrap();
            batch_docs = 0;
        }
    }
    if batch_docs > 0 {
        tx.send((batch, batch_docs)).unwrap();
    }
    drop(tx);

    for h in worker_handles {
        h.join().unwrap();
    }
    let durable_ms = t_start.elapsed().as_millis() as u64;
    done_flag.store(true, Ordering::Relaxed);
    if let Some(ph) = probe_handle {
        ph.join().unwrap();
    }

    let mut ol = overlap_lats.lock().unwrap();
    ol.sort_unstable();
    let fe = first_err.lock().unwrap();
    let mut fe_esc = Vec::new();
    json_escape_into(&mut fe_esc, fe.as_bytes());

    println!(
        "{{\"engine\":\"{}\",\"docs_ok\":{},\"batches_ok\":{},\"bytes_sent\":{},\"errors\":{},\"first_error\":\"{}\",\"durable_ms\":{},\"first_searchable_ms\":{},\"overlap\":{{\"ok\":{},\"errors\":{},\"p50_us\":{:.1},\"p95_us\":{:.1},\"p99_us\":{:.1},\"max_us\":{:.1}}}}}",
        engine,
        docs_ok.load(Ordering::Relaxed),
        batches_ok.load(Ordering::Relaxed),
        bytes_sent.load(Ordering::Relaxed),
        err_cnt.load(Ordering::Relaxed),
        String::from_utf8_lossy(&fe_esc),
        durable_ms,
        first_searchable_ms.load(Ordering::Relaxed),
        overlap_ok.load(Ordering::Relaxed),
        overlap_err.load(Ordering::Relaxed),
        percentile(&ol, 0.50),
        percentile(&ol, 0.95),
        percentile(&ol, 0.99),
        percentile(&ol, 1.00)
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: http_loadgen <bench|bulk> [options]");
        std::process::exit(1);
    }
    match args[1].as_str() {
        "bench" => run_bench(&args[2..]),
        "bulk" => run_bulk(&args[2..]),
        other => {
            eprintln!("Unknown subcommand: {}", other);
            std::process::exit(1);
        }
    }
}
