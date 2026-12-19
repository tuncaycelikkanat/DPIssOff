#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dpissoff_cli::executor::{ConnectFuture, RelayConfig, UpstreamConnectError, UpstreamConnector};
use dpissoff_cli::proxy::{LocalLoopbackProxy, ProxyAdmissionController, ProxyConfig};
use dpissoff_cli::resolver::{BoundedResolver, DnsBackendError, DnsLookupBackend};
use dpissoff_cli::sys::sock_diag::{LinuxPeerUidProvider, LocalPeerAuthorizer};
use dpissoff_cli::sys::sockopt::configure_relay_socket;
use dpissoff_core::resource::{MAX_BLOCKING_THREADS, ResourceBudget, TimeoutBudget};
use dpissoff_core::socks5::Socks5ReplyCode;
use dpissoff_core::ssrf::DestinationPolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::sync::oneshot;

const PUBLIC_TEST_IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const STREAM_CHUNK_SIZE: usize = 65_536;

struct FixedPublicDns;

impl DnsLookupBackend for FixedPublicDns {
    fn resolve_blocking(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, DnsBackendError> {
        Ok(vec![IpAddr::V4(PUBLIC_TEST_IP)])
    }
}

struct LoopbackRedirectConnector {
    redirect_target: SocketAddr,
}

impl UpstreamConnector for LoopbackRedirectConnector {
    fn connect(&self, target: SocketAddr, timeout: Duration) -> ConnectFuture<'_> {
        let actual = if target.ip() == IpAddr::V4(PUBLIC_TEST_IP) {
            self.redirect_target
        } else {
            target
        };
        Box::pin(async move {
            let fut = async move {
                let stream = TcpStream::connect(actual)
                    .await
                    .map_err(|err| UpstreamConnectError::from_io_error(&err))?;
                let _ = configure_relay_socket(&stream);
                let local = stream
                    .local_addr()
                    .map_err(|err| UpstreamConnectError::from_io_error(&err))?;
                Ok((stream, local))
            };
            match tokio::time::timeout(timeout, fut).await {
                Ok(res) => res,
                Err(_) => Err(UpstreamConnectError::TimedOut),
            }
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct ProcMetrics {
    vm_rss_kib: u64,
    vm_hwm_kib: u64,
    threads: u64,
    fds: usize,
    cpu_ticks: u64,
}

fn read_proc_metrics(pid: u32) -> Result<ProcMetrics, Box<dyn Error>> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let mut vm_rss_kib = 0_u64;
    let mut vm_hwm_kib = 0_u64;
    let mut threads = 0_u64;

    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            vm_rss_kib = rest
                .split_whitespace()
                .next()
                .ok_or("missing VmRSS value")?
                .parse()?;
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            vm_hwm_kib = rest
                .split_whitespace()
                .next()
                .ok_or("missing VmHWM value")?
                .parse()?;
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            threads = rest
                .split_whitespace()
                .next()
                .ok_or("missing Threads value")?
                .parse()?;
        }
    }

    let fds = fs::read_dir(format!("/proc/{pid}/fd"))?.count();

    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let close = stat.rfind(')').ok_or("malformed /proc stat")?;
    let after = stat.get(close + 1..).ok_or("short /proc stat")?;
    let fields: Vec<&str> = after.split_ascii_whitespace().collect();
    // After ')': field 3 (state) is index 0 -> field 14 (utime) is index 11, field 15 (stime) is index 12.
    let utime: u64 = fields.get(11).ok_or("missing utime")?.parse()?;
    let stime: u64 = fields.get(12).ok_or("missing stime")?.parse()?;

    Ok(ProcMetrics {
        vm_rss_kib,
        vm_hwm_kib,
        threads,
        fds,
        cpu_ticks: utime.saturating_add(stime),
    })
}

fn run_proxy_worker(upstream_str: &str, max_connections: u16) -> Result<(), Box<dyn Error>> {
    let upstream_addr: SocketAddr = upstream_str.parse()?;
    let rt = Builder::new_current_thread()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_io()
        .enable_time()
        .build()?;

    rt.block_on(async move {
        let budget = ResourceBudget::try_new(max_connections, TimeoutBudget::default())
            .map_err(|e| format!("budget error: {e}"))?;
        let proxy_cfg = ProxyConfig::from_current_rlimit(IpAddr::V4(Ipv4Addr::LOCALHOST), budget)?;
        let policy =
            DestinationPolicy::new(false, &[443]).map_err(|e| format!("policy error: {e}"))?;
        let controller = ProxyAdmissionController::new(
            proxy_cfg,
            LocalPeerAuthorizer::from_current_process(LinuxPeerUidProvider)?,
            BoundedResolver::new(policy, budget, Arc::new(FixedPublicDns)),
        );
        let proxy = LocalLoopbackProxy::bind_ephemeral(controller).await?;
        let proxy_addr = proxy.local_addr();
        let connector = Arc::new(LoopbackRedirectConnector {
            redirect_target: upstream_addr,
        });

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            proxy
                .serve_with_connector_until(
                    connector,
                    RelayConfig::default(),
                    Duration::from_millis(500),
                    async {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
        });

        println!("READY {proxy_addr}");
        std::io::stdout().flush()?;

        tokio::task::spawn_blocking(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            let _ = stdin.read_line(&mut line);
        })
        .await?;

        let _ = shutdown_tx.send(());
        let _ = server_task.await?;
        Ok(())
    })
}

struct SpawnedProxy {
    child: Child,
    stdin: std::process::ChildStdin,
    proxy_addr: SocketAddr,
    startup_elapsed: Duration,
}

fn spawn_proxy_child(
    exe: &std::path::Path,
    upstream_addr: SocketAddr,
    max_conns: u16,
) -> Result<SpawnedProxy, Box<dyn Error>> {
    let t0 = Instant::now();
    let mut child = Command::new(exe)
        .arg("--proxy")
        .arg(upstream_addr.to_string())
        .arg(max_conns.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;

    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let stdin = child.stdin.take().ok_or("missing child stdin")?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        let _ = child.kill();
        let _ = child.wait();
        return Err("proxy child exited before printing READY".into());
    }
    let startup_elapsed = t0.elapsed();
    let addr_str = line
        .trim()
        .strip_prefix("READY ")
        .ok_or("unexpected READY line")?;
    let proxy_addr: SocketAddr = addr_str.parse()?;
    Ok(SpawnedProxy {
        child,
        stdin,
        proxy_addr,
        startup_elapsed,
    })
}

fn shutdown_proxy_child(mut sp: SpawnedProxy) -> Result<Duration, Box<dyn Error>> {
    let t0 = Instant::now();
    sp.stdin.write_all(b"SHUTDOWN\n")?;
    sp.stdin.flush()?;
    drop(sp.stdin);
    let status = sp.child.wait()?;
    let elapsed = t0.elapsed();
    if !status.success() {
        return Err(format!("proxy exited unsuccessfully: {status}").into());
    }
    Ok(elapsed)
}

async fn start_upstream_server() -> Result<(SocketAddr, Arc<AtomicUsize>), Box<dyn Error>> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let active_handlers = Arc::new(AtomicUsize::new(0));
    let active_clone = Arc::clone(&active_handlers);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            let counter = Arc::clone(&active_clone);
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut kind = [0_u8; 1];
                if sock.read_exact(&mut kind).await.is_ok() {
                    match kind[0] {
                        b'E' => {
                            let mut buf = [0_u8; 63];
                            if sock.read_exact(&mut buf).await.is_ok() {
                                let _ = sock.write_all(b"E").await;
                                let _ = sock.write_all(&buf).await;
                            }
                            let _ = sock.shutdown().await;
                        }
                        b'S' => {
                            let mut len_buf = [0_u8; 8];
                            if sock.read_exact(&mut len_buf).await.is_ok() {
                                let total = u64::from_le_bytes(len_buf) as usize;
                                let mut remaining = total;
                                let mut sink = [0_u8; STREAM_CHUNK_SIZE];
                                while remaining > 0 {
                                    let want = remaining.min(sink.len());
                                    match sock.read(&mut sink[..want]).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => remaining -= n,
                                    }
                                }
                                if remaining == 0 {
                                    let _ = sock.write_all(b"DONE").await;
                                }
                            }
                            let _ = sock.shutdown().await;
                        }
                        b'H' => {
                            let mut hdr = [0_u8; 7];
                            if sock.read_exact(&mut hdr).await.is_ok()
                                && sock.write_all(b"HELD____").await.is_ok()
                            {
                                let mut drain = [0_u8; 64];
                                while let Ok(n) = sock.read(&mut drain).await {
                                    if n == 0 {
                                        break;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                counter.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });

    Ok((addr, active_handlers))
}

async fn connect_via_socks5(proxy_addr: SocketAddr) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| format!("connect error: {e}"))?;
    let _ = stream.set_nodelay(true);
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| format!("greet write error: {e}"))?;
    let mut greet = [0_u8; 2];
    stream
        .read_exact(&mut greet)
        .await
        .map_err(|e| format!("greet read error: {e}"))?;
    if greet != [0x05, 0x00] {
        return Err("unexpected SOCKS5 greeting reply".to_owned());
    }
    let host = b"bench.example.test";
    let mut req = Vec::with_capacity(7 + host.len());
    let host_len = u8::try_from(host.len()).map_err(|e| e.to_string())?;
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_len]);
    req.extend_from_slice(host);
    req.extend_from_slice(&443_u16.to_be_bytes());
    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("req write error: {e}"))?;

    let mut rep = [0_u8; 10];
    stream
        .read_exact(&mut rep)
        .await
        .map_err(|e| format!("rep read error: {e}"))?;
    if rep[1] != Socks5ReplyCode::Succeeded.as_byte() {
        return Err(format!("SOCKS5 connect failed with code {}", rep[1]));
    }
    Ok(stream)
}

fn percentile_ms(sorted: &[Duration], num: usize, den: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (sorted.len().saturating_sub(1) * num) / den;
    sorted[idx].as_secs_f64() * 1_000.0
}

fn median_ms(samples: &[Duration]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    percentile_ms(&sorted, 1, 2)
}

fn p95_ms(samples: &[Duration]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    percentile_ms(&sorted, 95, 100)
}

fn p99_ms(samples: &[Duration]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    percentile_ms(&sorted, 99, 100)
}

fn start_upstream_thread() -> Result<SocketAddr, Box<dyn Error>> {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok(rt) = Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
        else {
            return;
        };
        let _ = rt.block_on(async move {
            let (addr, _active) = start_upstream_server().await?;
            let _ = addr_tx.send(addr);
            std::future::pending::<()>().await;
            Ok::<(), Box<dyn Error>>(())
        });
    });
    Ok(addr_rx.recv()?)
}

fn run_driver() -> Result<(), Box<dyn Error>> {
    let exe = std::env::current_exe()?;
    let rt = Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;

    let upstream_addr = start_upstream_thread()?;
    println!(
        "Environment: release build, loopback (127.0.0.1), Tokio current_thread + max_blocking_threads={MAX_BLOCKING_THREADS}"
    );

    // 1. TEST-V2-P05: Startup / Shutdown latency across N = 20 cycles
    let mut startups = Vec::with_capacity(20);
    let mut shutdowns = Vec::with_capacity(20);
    for _ in 0..20 {
        let sp = spawn_proxy_child(&exe, upstream_addr, 256)?;
        startups.push(sp.startup_elapsed);
        let sd = shutdown_proxy_child(sp)?;
        shutdowns.push(sd);
    }
    println!(
        "[TEST-V2-P05] startup_shutdown N=20: startup_p50={:.3}ms startup_p95={:.3}ms | shutdown_p50={:.3}ms shutdown_p95={:.3}ms",
        median_ms(&startups),
        p95_ms(&startups),
        median_ms(&shutdowns),
        p95_ms(&shutdowns)
    );

    // Spawn long-lived proxy (`max_connections = 1024`) for P01, P04, P03, P02
    let proxy = spawn_proxy_child(&exe, upstream_addr, 1024)?;
    let proxy_pid = proxy.child.id();
    let proxy_addr = proxy.proxy_addr;

    // 2. TEST-V2-P01: Idle baseline
    let idle = read_proc_metrics(proxy_pid)?;
    println!(
        "[TEST-V2-P01] idle: VmRSS={:.2} MiB ({} KiB), VmHWM={:.2} MiB, FD_base={}, Threads={}",
        idle.vm_rss_kib as f64 / 1024.0,
        idle.vm_rss_kib,
        idle.vm_hwm_kib as f64 / 1024.0,
        idle.fds,
        idle.threads
    );

    // 3. TEST-V2-P04: Connect + SOCKS5 + NETLINK_SOCK_DIAG + 64B echo RTT latency (N = 200)
    // Warmup
    rt.block_on(async {
        for _ in 0..10 {
            let mut d = TcpStream::connect(upstream_addr).await?;
            d.write_all(&[b'E'; 64]).await?;
            let mut r = [0_u8; 64];
            d.read_exact(&mut r).await?;

            let mut p = connect_via_socks5(proxy_addr).await?;
            p.write_all(&[b'E'; 64]).await?;
            p.read_exact(&mut r).await?;
        }
        Ok::<(), Box<dyn Error>>(())
    })?;

    let mut direct_lat = Vec::with_capacity(200);
    let mut proxy_lat = Vec::with_capacity(200);
    rt.block_on(async {
        for _ in 0..200 {
            let t0 = Instant::now();
            let mut d = TcpStream::connect(upstream_addr).await?;
            let _ = d.set_nodelay(true);
            d.write_all(&[b'E'; 64]).await?;
            let mut r = [0_u8; 64];
            d.read_exact(&mut r).await?;
            direct_lat.push(t0.elapsed());
        }
        for _ in 0..200 {
            let t0 = Instant::now();
            let mut p = connect_via_socks5(proxy_addr).await?;
            p.write_all(&[b'E'; 64]).await?;
            let mut r = [0_u8; 64];
            p.read_exact(&mut r).await?;
            proxy_lat.push(t0.elapsed());
        }
        Ok::<(), Box<dyn Error>>(())
    })?;

    println!(
        "[TEST-V2-P04] latency N=200 (64B echo): direct p50={:.3}ms p95={:.3}ms p99={:.3}ms | proxy p50={:.3}ms p95={:.3}ms p99={:.3}ms | added_overhead p50={:.3}ms p95={:.3}ms p99={:.3}ms",
        median_ms(&direct_lat),
        p95_ms(&direct_lat),
        p99_ms(&direct_lat),
        median_ms(&proxy_lat),
        p95_ms(&proxy_lat),
        p99_ms(&proxy_lat),
        median_ms(&proxy_lat) - median_ms(&direct_lat),
        p95_ms(&proxy_lat) - p95_ms(&direct_lat),
        p99_ms(&proxy_lat) - p99_ms(&direct_lat),
    );

    // 4. TEST-V2-P03: TCP Throughput & CPU on 16 MiB and 64 MiB (N = 5 each)
    let payload_chunk = vec![0xA5_u8; STREAM_CHUNK_SIZE];
    for size_mib in [16_usize, 64_usize] {
        let total_bytes = size_mib * 1024 * 1024;
        let len_hdr = (total_bytes as u64).to_le_bytes();

        let mut direct_mbps = Vec::with_capacity(5);
        for _ in 0..5 {
            let elapsed = rt.block_on(async {
                let t0 = Instant::now();
                let mut d = TcpStream::connect(upstream_addr).await?;
                let _ = d.set_nodelay(true);
                d.write_all(b"S").await?;
                d.write_all(&len_hdr).await?;
                let mut sent = 0;
                while sent < total_bytes {
                    let want = (total_bytes - sent).min(payload_chunk.len());
                    d.write_all(&payload_chunk[..want]).await?;
                    sent += want;
                }
                let mut ack = [0_u8; 4];
                d.read_exact(&mut ack).await?;
                if &ack != b"DONE" {
                    return Err::<Duration, Box<dyn Error>>("bad direct ack".into());
                }
                Ok(t0.elapsed())
            })?;
            direct_mbps.push((total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0));
        }

        let before = read_proc_metrics(proxy_pid)?;
        let wall_start = Instant::now();
        let mut proxy_mbps = Vec::with_capacity(5);
        for _ in 0..5 {
            let elapsed = rt.block_on(async {
                let t0 = Instant::now();
                let mut p = connect_via_socks5(proxy_addr).await?;
                p.write_all(b"S").await?;
                p.write_all(&len_hdr).await?;
                let mut sent = 0;
                while sent < total_bytes {
                    let want = (total_bytes - sent).min(payload_chunk.len());
                    p.write_all(&payload_chunk[..want]).await?;
                    sent += want;
                }
                let mut ack = [0_u8; 4];
                p.read_exact(&mut ack).await?;
                if &ack != b"DONE" {
                    return Err::<Duration, Box<dyn Error>>("bad proxy ack".into());
                }
                Ok(t0.elapsed())
            })?;
            proxy_mbps.push((total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0));
        }
        let total_wall = wall_start.elapsed().as_secs_f64();
        let after = read_proc_metrics(proxy_pid)?;

        direct_mbps.sort_by(|a, b| a.total_cmp(b));
        proxy_mbps.sort_by(|a, b| a.total_cmp(b));
        let d_med = direct_mbps[direct_mbps.len() / 2];
        let p_med = proxy_mbps[proxy_mbps.len() / 2];
        let ratio_pct = (p_med / d_med) * 100.0;
        let cpu_ticks = after.cpu_ticks.saturating_sub(before.cpu_ticks);
        let cpu_secs = cpu_ticks as f64 / 100.0;
        let cpu_pct_burst = (cpu_secs / total_wall) * 100.0;
        // Scale to 100 Mbps linearly based on total bytes (5 * total_bytes * 8 bits = Mbits transferred)
        let total_mbits = (5 * total_bytes * 8) as f64 / 1_000_000.0;
        let cpu_pct_at_100m = if cpu_secs > 0.0 {
            let secs_at_100m = total_mbits / 100.0;
            (cpu_secs / secs_at_100m) * 100.0
        } else {
            0.0
        };

        println!(
            "[TEST-V2-P03] throughput {size_mib}MiB N=5: direct_med={d_med:.1} Mbps | proxy_med={p_med:.1} Mbps ({ratio_pct:.1}% of baseline) | proxy_cpu_ticks={cpu_ticks} ({cpu_secs:.3}s in {total_wall:.3}s => burst_cpu={cpu_pct_burst:.1}%, scaled@100Mbps={cpu_pct_at_100m:.2}%)"
        );
    }

    // 5. TEST-V2-P02: Concurrent 256 and 1024 connections + post-close FD cleanup
    for target_conns in [256_usize, 1024_usize] {
        let mut conns = Vec::with_capacity(target_conns);
        let mut opened = 0_usize;
        // Open in batches of 16 to stay safely within MAX_PENDING_HANDSHAKES (64) & PEER_AUTH (16).
        for chunk_start in (0..target_conns).step_by(16) {
            let chunk_end = (chunk_start + 16).min(target_conns);
            let mut batch = rt.block_on(async {
                let mut futs = Vec::with_capacity(chunk_end - chunk_start);
                for _ in chunk_start..chunk_end {
                    futs.push(tokio::spawn(async move {
                        let mut s = connect_via_socks5(proxy_addr).await?;
                        s.write_all(b"HOLD____").await?;
                        let mut ack = [0_u8; 8];
                        s.read_exact(&mut ack).await?;
                        if &ack != b"HELD____" {
                            return Err::<TcpStream, Box<dyn Error + Send + Sync>>(
                                "bad HELD ack".into(),
                            );
                        }
                        Ok(s)
                    }));
                }
                let mut out = Vec::with_capacity(futs.len());
                for f in futs {
                    out.push(
                        f.await
                            .map_err(|e| e.to_string())?
                            .map_err(|e| e.to_string())?,
                    );
                }
                Ok::<Vec<TcpStream>, Box<dyn Error>>(out)
            })?;
            opened += batch.len();
            conns.append(&mut batch);
        }

        // Allow proxy event loop to settle briefly
        std::thread::sleep(Duration::from_millis(50));
        let peak = read_proc_metrics(proxy_pid)?;
        drop(conns);
        std::thread::sleep(Duration::from_millis(150));
        let after_close = read_proc_metrics(proxy_pid)?;

        println!(
            "[TEST-V2-P02] concurrent={opened}/{target_conns}: VmRSS={:.2} MiB ({} KiB), VmHWM={:.2} MiB, peak_FD={}, Threads={} | post_close_FD={}, post_close_VmRSS={:.2} MiB",
            peak.vm_rss_kib as f64 / 1024.0,
            peak.vm_rss_kib,
            peak.vm_hwm_kib as f64 / 1024.0,
            peak.fds,
            peak.threads,
            after_close.fds,
            after_close.vm_rss_kib as f64 / 1024.0
        );
    }

    let final_shutdown = shutdown_proxy_child(proxy)?;
    println!(
        "[TEST-V2-P05-FINAL] long_lived_proxy graceful shutdown={:.3}ms",
        final_shutdown.as_secs_f64() * 1_000.0
    );

    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--proxy") {
        let upstream = args.get(2).ok_or("missing upstream addr")?;
        let max_conns: u16 = args.get(3).ok_or("missing max_conns")?.parse()?;
        return run_proxy_worker(upstream, max_conns);
    }
    run_driver()
}
