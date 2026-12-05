use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::sync::Semaphore;

fn read_proc_status(pid: u32) -> (u64, u64, u64) {
    let mut rss = 0;
    let mut hwm = 0;
    let mut threads = 0;
    if let Ok(text) = fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                hwm = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("Threads:") {
                threads = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            }
        }
    }
    (rss, hwm, threads)
}

fn count_fds(pid: u32) -> usize {
    fs::read_dir(format!("/proc/{pid}/fd")).map(|d| d.count()).unwrap_or(0)
}

fn read_cpu_ticks(pid: u32) -> u64 {
    if let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some(rparen) = raw.rfind(')') {
            let fields: Vec<&str> = raw[rparen + 2..].split_whitespace().collect();
            if fields.len() > 12 {
                let utime: u64 = fields[11].parse().unwrap_or(0);
                let stime: u64 = fields[12].parse().unwrap_or(0);
                return utime + stime;
            }
        }
    }
    0
}

fn run_proxy_mode(target_port: u16) {
    // Matches Architecture V2: current_thread + max_blocking_threads(16)
    let rt = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(16)
        .build()
        .expect("tokio current_thread rt");

    rt.block_on(async move {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        println!("{port}");
        let _ = std::io::stdout().flush();

        let sem = Arc::new(Semaphore::new(260));
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("sigterm handler");

        loop {
            tokio::select! {
                _ = sigterm.recv() => {
                    break;
                }
                res = listener.accept() => {
                    let Ok((mut c_stream, _)) = res else { break };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        let Ok(mut u_stream) = TcpStream::connect(("127.0.0.1", target_port)).await else {
                            return;
                        };
                        let _ = c_stream.set_nodelay(true);
                        let _ = u_stream.set_nodelay(true);
                        let _ = tokio::io::copy_bidirectional(&mut c_stream, &mut u_stream).await;
                    });
                }
            }
        }
    });
}

fn spawn_proxy_child(exe: &str, target_port: u16) -> (Child, u16) {
    let mut child = Command::new(exe)
        .arg("--proxy-mode")
        .arg(target_port.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn tokio proxy");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read port");
    let port: u16 = line.trim().parse().expect("parse port");
    (child, port)
}

fn median_f64(vals: &mut [f64]) -> f64 {
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        (vals[n / 2 - 1] + vals[n / 2]) / 2.0
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 3 && args[1] == "--proxy-mode" {
        let tp: u16 = args[2].parse().expect("target port");
        run_proxy_mode(tp);
        return;
    }

    let rt = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(16)
        .build()
        .expect("driver rt");

    let exe = env::current_exe().expect("current_exe");
    let exe_str = exe.to_string_lossy().to_string();

    let json = rt.block_on(async move {
        let echo_listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo bind");
        let echo_port = echo_listener.local_addr().expect("echo addr").port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // 1. Verify max_blocking_threads(16) cap under 32 concurrent blocking tasks
        let mut blocking_handles = Vec::new();
        for _ in 0..32 {
            blocking_handles.push(tokio::task::spawn_blocking(|| {
                std::thread::sleep(Duration::from_millis(80));
            }));
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        let (_r0, _h0, peak_threads_under_32_blocking) = read_proc_status(std::process::id());
        for h in blocking_handles {
            let _ = h.await;
        }

        // 2. Startup + graceful SIGTERM shutdown timing (5 runs)
        let mut startup_ms = Vec::new();
        let mut shutdown_ms = Vec::new();
        for _ in 0..5 {
            let t0 = Instant::now();
            let (mut ch, _p) = spawn_proxy_child(&exe_str, echo_port);
            startup_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            let t1 = Instant::now();
            let _ = Command::new("kill").arg("-TERM").arg(ch.id().to_string()).status();
            let _ = ch.wait();
            shutdown_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
        }

        // 3. Long-lived Tokio proxy measurements
        let (mut proxy_child, proxy_port) = spawn_proxy_child(&exe_str, echo_port);
        let pid = proxy_child.id();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let (idle_rss_kb, idle_hwm_kb, idle_threads) = read_proc_status(pid);
        let base_fds = count_fds(pid);
        let cpu0 = read_cpu_ticks(pid);
        tokio::time::sleep(Duration::from_millis(250)).await;
        let idle_cpu_ticks = read_cpu_ticks(pid).saturating_sub(cpu0);

        // 4. Concurrency scaling (10, 50, 100, 256)
        let mut scaling_json = Vec::new();
        let mut all_targets_met = true;
        for n in [10usize, 50, 100, 256] {
            let mut conns = Vec::with_capacity(n);
            for _ in 0..n {
                if let Ok(mut s) = TcpStream::connect(("127.0.0.1", proxy_port)).await {
                    let _ = s.write_all(b"PING").await;
                    let mut r = [0u8; 4];
                    if s.read_exact(&mut r).await.is_ok() {
                        conns.push(s);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
            let (rss_kb, hwm_kb, threads) = read_proc_status(pid);
            let fds = count_fds(pid);
            let opened = conns.len();
            all_targets_met &= opened == n;
            drop(conns);
            tokio::time::sleep(Duration::from_millis(100)).await;
            scaling_json.push(format!(
                concat!(
                    "      {{\n",
                    "        \"concurrent_connections\": {},\n",
                    "        \"opened_ok\": {},\n",
                    "        \"vm_rss_mib\": {:.2},\n",
                    "        \"vm_hwm_mib\": {:.2},\n",
                    "        \"fds\": {},\n",
                    "        \"expected_fd_approx\": {},\n",
                    "        \"threads\": {}\n",
                    "      }}"
                ),
                n,
                opened,
                rss_kb as f64 / 1024.0,
                hwm_kb as f64 / 1024.0,
                fds,
                base_fds + 2 * opened,
                threads
            ));
        }
        let fds_after_scaling = count_fds(pid);

        // 5. Connect latency (30 runs)
        let mut direct_lat = Vec::with_capacity(30);
        let mut proxy_lat = Vec::with_capacity(30);
        for _ in 0..30 {
            let t0 = Instant::now();
            if let Ok(s) = TcpStream::connect(("127.0.0.1", echo_port)).await {
                direct_lat.push(t0.elapsed().as_secs_f64() * 1000.0);
                drop(s);
            }
            let t1 = Instant::now();
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", proxy_port)).await {
                let _ = s.write_all(b"L").await;
                let mut b = [0u8; 1];
                let _ = s.read_exact(&mut b).await;
                proxy_lat.push(t1.elapsed().as_secs_f64() * 1000.0);
            }
        }
        let d_p50 = median_f64(&mut direct_lat);
        let d_p95 = direct_lat[((direct_lat.len() as f64 * 0.95) as usize).saturating_sub(1)];
        let p_p50 = median_f64(&mut proxy_lat);
        let p_p95 = proxy_lat[((proxy_lat.len() as f64 * 0.95) as usize).saturating_sub(1)];

        // 6. Local 16 MiB throughput (3 runs)
        let payload = Arc::new(vec![b'T'; 16 * 1024 * 1024]);
        let mut d_mbps = Vec::new();
        let mut p_mbps = Vec::new();
        let mut active_cpu_ticks = 0u64;

        for _ in 0..3 {
            let s = TcpStream::connect(("127.0.0.1", echo_port)).await.expect("direct tp");
            let (mut sr, mut sw) = s.into_split();
            let pay = Arc::clone(&payload);
            let t0 = Instant::now();
            let wt = tokio::spawn(async move {
                let _ = sw.write_all(&pay).await;
                let _ = sw.shutdown().await;
            });
            let mut tot = 0usize;
            let mut rbuf = vec![0u8; 65536];
            while let Ok(n) = sr.read(&mut rbuf).await {
                if n == 0 {
                    break;
                }
                tot += n;
            }
            let _ = wt.await;
            d_mbps.push((tot as f64 * 8.0 / 1e6) / t0.elapsed().as_secs_f64().max(1e-6));

            let c0 = read_cpu_ticks(pid);
            let ps = TcpStream::connect(("127.0.0.1", proxy_port)).await.expect("proxy tp");
            let (mut pr, mut pw) = ps.into_split();
            let pay2 = Arc::clone(&payload);
            let t1 = Instant::now();
            let wt2 = tokio::spawn(async move {
                let _ = pw.write_all(&pay2).await;
                let _ = pw.shutdown().await;
            });
            let mut ptot = 0usize;
            while let Ok(n) = pr.read(&mut rbuf).await {
                if n == 0 {
                    break;
                }
                ptot += n;
            }
            let _ = wt2.await;
            p_mbps.push((ptot as f64 * 8.0 / 1e6) / t1.elapsed().as_secs_f64().max(1e-6));
            active_cpu_ticks += read_cpu_ticks(pid).saturating_sub(c0);
        }

        let _ = Command::new("kill").arg("-TERM").arg(pid.to_string()).status();
        let _ = proxy_child.wait();

        let startup_med = median_f64(&mut startup_ms);
        let shutdown_med = median_f64(&mut shutdown_ms);
        let d_tp_med = median_f64(&mut d_mbps);
        let p_tp_med = median_f64(&mut p_mbps);
        let ratio = (p_tp_med / d_tp_med) * 100.0;
        let blocking_cap_ok = peak_threads_under_32_blocking <= 17;
        let status = if all_targets_met && blocking_cap_ok {
            "PASS"
        } else {
            "PARTIAL"
        };

        format!(
            concat!(
                "{{\n",
                "  \"suite\": \"rust_tokio_bench\",\n",
                "  \"status\": \"{}\",\n",
                "  \"targets_met\": {},\n",
                "  \"tokio_runtime\": \"current_thread + max_blocking_threads(16)\",\n",
                "  \"measurements\": {{\n",
                "    \"startup_median_ms\": {:.2},\n",
                "    \"shutdown_median_ms\": {:.2},\n",
                "    \"peak_threads_under_32_blocking\": {},\n",
                "    \"idle\": {{\n",
                "      \"vm_rss_mib\": {:.2},\n",
                "      \"vm_hwm_mib\": {:.2},\n",
                "      \"base_fds\": {},\n",
                "      \"threads\": {},\n",
                "      \"idle_cpu_ticks_250ms\": {}\n",
                "    }},\n",
                "    \"concurrency_scaling\": [\n{}\n    ],\n",
                "    \"fds_after_scaling\": {},\n",
                "    \"connect_latency_ms\": {{\n",
                "      \"direct_p50\": {:.3},\n",
                "      \"direct_p95\": {:.3},\n",
                "      \"proxy_roundtrip_p50\": {:.3},\n",
                "      \"proxy_roundtrip_p95\": {:.3}\n",
                "    }},\n",
                "    \"throughput_16mib_mbps\": {{\n",
                "      \"direct_median\": {:.1},\n",
                "      \"proxy_median\": {:.1},\n",
                "      \"proxy_vs_baseline_pct\": {:.2},\n",
                "      \"proxy_active_cpu_ticks_total\": {}\n",
                "    }}\n",
                "  }}\n",
                "}}\n"
            ),
            status,
            all_targets_met && blocking_cap_ok,
            startup_med,
            shutdown_med,
            peak_threads_under_32_blocking,
            idle_rss_kb as f64 / 1024.0,
            idle_hwm_kb as f64 / 1024.0,
            base_fds,
            idle_threads,
            idle_cpu_ticks,
            scaling_json.join(",\n"),
            fds_after_scaling,
            d_p50,
            d_p95,
            p_p50,
            p_p95,
            d_tp_med,
            p_tp_med,
            ratio,
            active_cpu_ticks,
        )
    });

    let results_base = env::var("DPISSOFF_RESULTS_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .expect("research dir")
                .join("results")
        });
    let out_path = results_base.join("rust_tokio_bench.json");
    let _ = fs::create_dir_all(out_path.parent().expect("results dir"));
    fs::write(&out_path, &json).expect("write json");
    print!("{json}");
}
