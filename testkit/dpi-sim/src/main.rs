#![forbid(unsafe_code)]

//! Test-only synthetic stateless SNI inspector and throughput sink for rootless `netns` labs.
//! Zero external dependencies; never included in production binaries.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

const MAX_FIRST_READ: usize = 16 * 1024;
const RELAY_BUF: usize = 64 * 1024;

#[derive(Clone, Copy)]
enum Mode {
    Proxy,
    Echo,
    Throughput,
}

struct Config {
    mode: Mode,
    listen: String,
    upstream: Option<String>,
    block_domains: Vec<String>,
}

fn parse_args() -> Result<Config, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut mode = Mode::Proxy;
    let mut listen: Option<String> = None;
    let mut upstream: Option<String> = None;
    let mut block_domains = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                let value = args.get(i).ok_or("--mode requires a value")?;
                mode = match value.as_str() {
                    "proxy" => Mode::Proxy,
                    "echo" => Mode::Echo,
                    "throughput" => Mode::Throughput,
                    other => return Err(format!("unsupported mode: {other}")),
                };
            }
            "--listen" => {
                i += 1;
                listen = Some(args.get(i).ok_or("--listen requires an address")?.clone());
            }
            "--upstream" => {
                i += 1;
                upstream = Some(args.get(i).ok_or("--upstream requires an address")?.clone());
            }
            "--block" => {
                i += 1;
                block_domains.push(
                    args.get(i)
                        .ok_or("--block requires a domain")?
                        .to_ascii_lowercase(),
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    let listen = listen.ok_or("--listen <addr:port> is required")?;
    if matches!(mode, Mode::Proxy) && upstream.is_none() {
        return Err("--upstream <addr:port> is required in proxy mode".to_owned());
    }

    Ok(Config {
        mode,
        listen,
        upstream,
        block_domains,
    })
}

/// Stateless single-read TLS ClientHello SNI extractor matching a simple middlebox DPI.
/// Intentionally inspects only the first TCP read (first TLS record).
fn extract_single_record_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let payload_end = 5usize.checked_add(rec_len)?;
    if buf.len() < payload_end {
        return None;
    }
    let hs = &buf[5..payload_end];
    if hs.len() < 42 || hs[0] != 0x01 {
        return None;
    }
    // Skip handshake header (4) + version (2) + random (32)
    let mut pos = 38;
    let sid_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    let comp_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total)?;
    if ext_end > hs.len() {
        return None;
    }
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        let next = pos.checked_add(ext_len)?;
        if next > ext_end {
            return None;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
            let list_end = pos.checked_add(2)?.checked_add(list_len)?;
            if list_end <= next && hs[pos + 2] == 0x00 {
                let name_len = u16::from_be_bytes([hs[pos + 3], hs[pos + 4]]) as usize;
                let name_start = pos + 5;
                let name_end = name_start.checked_add(name_len)?;
                if name_end <= list_end {
                    return std::str::from_utf8(&hs[name_start..name_end])
                        .ok()
                        .map(str::to_ascii_lowercase);
                }
            }
        }
        pos = next;
    }
    None
}

fn is_blocked(sni: &str, block_domains: &[String]) -> bool {
    block_domains
        .iter()
        .any(|d| sni == d || sni.ends_with(&format!(".{d}")))
}

fn relay_pair(mut client: TcpStream, mut upstream: TcpStream, initial: &[u8]) -> io::Result<()> {
    if !initial.is_empty() {
        upstream.write_all(initial)?;
    }
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let t = thread::spawn(move || {
        let mut buf = vec![0u8; RELAY_BUF];
        while let Ok(n) = client_read.read(&mut buf) {
            if n == 0 || upstream_write.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = upstream_write.shutdown(std::net::Shutdown::Write);
    });
    let mut buf = vec![0u8; RELAY_BUF];
    while let Ok(n) = upstream.read(&mut buf) {
        if n == 0 || client.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
    Ok(())
}

fn handle_proxy(mut client: TcpStream, upstream_addr: &str, block_domains: &[String]) {
    let mut first = vec![0u8; MAX_FIRST_READ];
    let Ok(n) = client.read(&mut first) else {
        return;
    };
    if n == 0 {
        return;
    }
    let initial = &first[..n];
    if let Some(sni) = extract_single_record_sni(initial) {
        if is_blocked(&sni, block_domains) {
            // Simulate stateless DPI drop/close on matching single-record SNI.
            let _ = client.shutdown(std::net::Shutdown::Both);
            return;
        }
    }
    if let Ok(upstream) = TcpStream::connect(upstream_addr) {
        let _ = relay_pair(client, upstream, initial);
    }
}

fn handle_echo(mut client: TcpStream) {
    let mut buf = vec![0u8; RELAY_BUF];
    while let Ok(n) = client.read(&mut buf) {
        if n == 0 {
            break;
        }
        if client.write_all(b"OK:").is_err() || client.write_all(&buf[..n]).is_err() {
            break;
        }
    }
}

fn handle_throughput(mut client: TcpStream) {
    let mut buf = vec![0u8; RELAY_BUF];
    // Drain incoming payload until EOF (client half-closes after sending N bytes), then reply total.
    let mut total = 0u64;
    while let Ok(n) = client.read(&mut buf) {
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
    }
    let _ = writeln!(client, "{total}");
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };
    let listener = match TcpListener::bind(&cfg.listen) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("error: bind failed on {}: {err}", cfg.listen);
            std::process::exit(1);
        }
    };
    eprintln!("listening={}", cfg.listen);

    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let mode = cfg.mode;
        let upstream = cfg.upstream.clone();
        let blocks = cfg.block_domains.clone();
        thread::spawn(move || match mode {
            Mode::Proxy => {
                if let Some(addr) = upstream.as_deref() {
                    handle_proxy(stream, addr, &blocks);
                }
            }
            Mode::Echo => handle_echo(stream),
            Mode::Throughput => handle_throughput(stream),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let mut ext = Vec::new();
        let name_len = sni_bytes.len() as u16;
        let list_len = name_len + 3;
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(list_len + 2).to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&name_len.to_be_bytes());
        ext.extend_from_slice(sni_bytes);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // cipher suite
        body.push(1);
        body.push(0); // compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01);
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_single_record_sni_and_ignores_segmented_records() {
        let hello = synthetic_client_hello("blocked.example");
        assert_eq!(
            extract_single_record_sni(&hello).as_deref(),
            Some("blocked.example")
        );
        assert!(is_blocked(
            "blocked.example",
            &["blocked.example".to_owned()]
        ));
        assert!(is_blocked(
            "sub.blocked.example",
            &["blocked.example".to_owned()]
        ));
        assert!(!is_blocked(
            "allowed.example",
            &["blocked.example".to_owned()]
        ));

        // Split TLS record header simulates `tlsrec:sni` / `split:sni`
        assert_eq!(extract_single_record_sni(&hello[..20]), None);
    }
}
