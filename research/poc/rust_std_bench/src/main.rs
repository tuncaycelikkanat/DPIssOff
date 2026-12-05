use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn read_proc_rss_kb(pid: u32) -> (u64, u64, u64) {
    let path = format!("/proc/{pid}/status");
    let mut rss = 0;
    let mut hwm = 0;
    let mut threads = 0;
    if let Ok(text) = fs::read_to_string(path) {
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

fn copy_one_way(mut src: TcpStream, mut dst: TcpStream) {
    let mut buf = [0u8; 8192];
    loop {
        match src.read(&mut buf) {
            Ok(0) => {
                let _ = dst.shutdown(Shutdown::Write);
                break;
            }
            Ok(n) => {
                if dst.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn run_proxy_mode(target_port: u16) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
    let port = listener.local_addr().expect("local_addr").port();
    println!("{port}");
    let _ = std::io::stdout().flush();

    for stream in listener.incoming() {
        let Ok(c_stream) = stream else { break };
        thread::spawn(move || {
            let Ok(u_stream) = TcpStream::connect(("127.0.0.1", target_port)) else {
                return;
            };
            let _ = c_stream.set_nodelay(true);
            let _ = u_stream.set_nodelay(true);
            let (Ok(c_r), Ok(c_w), Ok(u_r), Ok(u_w)) = (
                c_stream.try_clone(),
                c_stream.try_clone(),
                u_stream.try_clone(),
                u_stream.try_clone(),
            ) else {
                return;
            };
            let t1 = thread::spawn(move || copy_one_way(c_r, u_w));
            let t2 = thread::spawn(move || copy_one_way(u_r, c_w));
            let _ = t1.join();
            let _ = t2.join();
        });
    }
}

fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("echo bind");
    let port = listener.local_addr().expect("echo addr").port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let _ = s.set_nodelay(true);
            thread::spawn(move || {
                let mut buf = [0u8; 65536];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn spawn_proxy_child(exe: &str, target_port: u16) -> (Child, u16) {
    let mut child = Command::new(exe)
        .arg("--proxy-mode")
        .arg(target_port.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy child");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read proxy port");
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

    let exe = env::current_exe().expect("current_exe");
    let exe_str = exe.to_string_lossy().to_string();
    let echo_port = spawn_echo_server();

    // 1. Startup time (5 runs)
    let mut startup_ms = Vec::new();
    for _ in 0..5 {
        let t0 = Instant::now();
        let (mut ch, _p) = spawn_proxy_child(&exe_str, echo_port);
        startup_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        let _ = ch.kill();
        let _ = ch.wait();
    }

    // 2. Long-lived proxy measurement
    let (mut proxy_child, proxy_port) = spawn_proxy_child(&exe_str, echo_port);
    let pid = proxy_child.id();
    thread::sleep(Duration::from_millis(80));

    let (idle_rss_kb, idle_hwm_kb, idle_threads) = read_proc_rss_kb(pid);
    let base_fds = count_fds(pid);
    let cpu0 = read_cpu_ticks(pid);
    thread::sleep(Duration::from_millis(250));
    let idle_cpu_ticks = read_cpu_ticks(pid).saturating_sub(cpu0);

    // 3. Concurrency scaling (10, 50, 100, 256)
    let mut scaling_json = Vec::new();
    let mut all_targets_met = true;
    for n in [10usize, 50, 100, 256] {
        let mut conns = Vec::with_capacity(n);
        for _ in 0..n {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", proxy_port)) {
                let _ = s.write_all(b"PING");
                let mut r = [0u8; 4];
                if s.read_exact(&mut r).is_ok() {
                    conns.push(s);
                }
            }
        }
        thread::sleep(Duration::from_millis(80));
        let (rss_kb, hwm_kb, threads) = read_proc_rss_kb(pid);
        let fds = count_fds(pid);
        let opened = conns.len();
        all_targets_met &= opened == n;
        drop(conns);
        thread::sleep(Duration::from_millis(120));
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

    // 4. Connect latency (30 runs)
    let mut direct_lat = Vec::with_capacity(30);
    let mut proxy_lat = Vec::with_capacity(30);
    for _ in 0..30 {
        let t0 = Instant::now();
        if let Ok(s) = TcpStream::connect(("127.0.0.1", echo_port)) {
            direct_lat.push(t0.elapsed().as_secs_f64() * 1000.0);
            drop(s);
        }
        let t1 = Instant::now();
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", proxy_port)) {
            let _ = s.write_all(b"L");
            let mut b = [0u8; 1];
            let _ = s.read_exact(&mut b);
            proxy_lat.push(t1.elapsed().as_secs_f64() * 1000.0);
        }
    }
    let d_p50 = median_f64(&mut direct_lat);
    let d_p95 = direct_lat[((direct_lat.len() as f64 * 0.95) as usize).saturating_sub(1)];
    let p_p50 = median_f64(&mut proxy_lat);
    let p_p95 = proxy_lat[((proxy_lat.len() as f64 * 0.95) as usize).saturating_sub(1)];

    // 5. Local 16 MiB throughput (3 runs direct vs proxy)
    let payload = Arc::new(vec![b'R'; 16 * 1024 * 1024]);
    let mut d_mbps = Vec::new();
    let mut p_mbps = Vec::new();
    let mut active_cpu_ticks = 0u64;

    for _ in 0..3 {
        let s = TcpStream::connect(("127.0.0.1", echo_port)).expect("direct tp");
        let mut s_r = s.try_clone().expect("clone");
        let mut s_w = s;
        let pay = Arc::clone(&payload);
        let t0 = Instant::now();
        let wt = thread::spawn(move || {
            let _ = s_w.write_all(&pay);
            let _ = s_w.shutdown(Shutdown::Write);
        });
        let mut tot = 0usize;
        let mut rbuf = [0u8; 65536];
        while let Ok(n) = s_r.read(&mut rbuf) {
            if n == 0 {
                break;
            }
            tot += n;
        }
        let _ = wt.join();
        d_mbps.push((tot as f64 * 8.0 / 1e6) / t0.elapsed().as_secs_f64().max(1e-6));

        let c0 = read_cpu_ticks(pid);
        let ps = TcpStream::connect(("127.0.0.1", proxy_port)).expect("proxy tp");
        let mut ps_r = ps.try_clone().expect("clone");
        let mut ps_w = ps;
        let pay2 = Arc::clone(&payload);
        let t1 = Instant::now();
        let wt2 = thread::spawn(move || {
            let _ = ps_w.write_all(&pay2);
            let _ = ps_w.shutdown(Shutdown::Write);
        });
        let mut ptot = 0usize;
        while let Ok(n) = ps_r.read(&mut rbuf) {
            if n == 0 {
                break;
            }
            ptot += n;
        }
        let _ = wt2.join();
        p_mbps.push((ptot as f64 * 8.0 / 1e6) / t1.elapsed().as_secs_f64().max(1e-6));
        active_cpu_ticks += read_cpu_ticks(pid).saturating_sub(c0);
    }

    let _ = proxy_child.kill();
    let _ = proxy_child.wait();

    let startup_med = median_f64(&mut startup_ms);
    let d_tp_med = median_f64(&mut d_mbps);
    let p_tp_med = median_f64(&mut p_mbps);
    let ratio = (p_tp_med / d_tp_med) * 100.0;

    let status = if all_targets_met { "PASS" } else { "PARTIAL" };
    let json = format!(
        concat!(
            "{{\n",
            "  \"suite\": \"rust_std_bench\",\n",
            "  \"status\": \"{}\",\n",
            "  \"targets_met\": {},\n",
            "  \"dependencies\": [],\n",
            "  \"measurements\": {{\n",
            "    \"startup_median_ms\": {:.2},\n",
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
            "  }},\n",
            "  \"note\": \"Thread-per-connection std::net baseline (zero external crates). Tokio current_thread benchmark is in rust_tokio_bench.\"\n",
            "}}\n"
        ),
        status,
        all_targets_met,
        startup_med,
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
    );

    let results_base = env::var("DPISSOFF_RESULTS_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .expect("research dir")
                .join("results")
        });
    let out_path = results_base.join("rust_std_bench.json");
    let _ = fs::create_dir_all(out_path.parent().expect("results dir"));
    fs::write(&out_path, &json).expect("write json");
    print!("{json}");
}
