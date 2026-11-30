//! Multi-process CLI e2e harness: wires `filejaunt send` and
//! `filejaunt receive` through pipes exactly like a human would (blobs +
//! passphrase out-of-band), draining both stdouts continuously and
//! capturing both stderrs.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;

/// Path to the freshly built `filejaunt` binary. Resolved at runtime across
/// profiles (a `--release` test run and a debug run can coexist in target/).
pub fn bin_path() -> String {
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/../target");
    for prof in ["release", "debug"] {
        let p = format!("{base}/{prof}/filejaunt");
        if std::path::Path::new(&p).exists() {
            return p;
        }
    }
    format!("{base}/release/filejaunt")
}

pub struct RunResult {
    pub code: Option<i32>,
    pub stdout: Vec<String>,
    pub stderr: String,
}

impl RunResult {
    pub fn json_events(&self, ty: &str) -> Vec<serde_json::Value> {
        self.stdout
            .iter()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v["type"] == ty)
            .collect()
    }

    pub fn exit_code(&self) -> i32 {
        self.code.unwrap_or(-1)
    }
}

/// How the receiver handles the consent prompt. `None` (the default) passes
/// `--yes`; with anything else `--yes` is left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consent {
    /// stdin stays a pipe: a non-interactive run cannot answer, so the
    /// receiver must refuse to write.
    Refuse,
    /// stdin is a pseudo-terminal and `line` is typed once the prompt
    /// shows up (the interactive path, end to end).
    Answer(String),
}

struct Shared {
    rx_stdin: Mutex<Option<Box<dyn Write + Send>>>,
    tx_stdin: Mutex<Option<ChildStdin>>,
}

impl Shared {
    /// Close both stdin pipes (peer reads get EOF).
    fn close_all(&self) {
        self.rx_stdin.lock().unwrap().take();
        self.tx_stdin.lock().unwrap().take();
    }

    fn write_to(&self, which: bool, line: &str) {
        if which {
            let mut guard = self.rx_stdin.lock().unwrap();
            if let Some(stdin) = guard.as_mut() {
                let _ = writeln!(stdin, "{line}");
                let _ = stdin.flush();
            }
        } else {
            let mut guard = self.tx_stdin.lock().unwrap();
            if let Some(stdin) = guard.as_mut() {
                let _ = writeln!(stdin, "{line}");
                let _ = stdin.flush();
            }
        }
    }
}

#[derive(Default)]
pub struct PairOpts {
    pub sender_args: Vec<String>,
    pub receiver_args: Vec<String>,
    /// Tamper the blob-1 before it reaches the receiver (SDP substitution).
    pub tamper_blob1: Option<fn(&str) -> String>,
    /// Passphrase fed to the receiver (defaults to the real one).
    pub receiver_passphrase: Option<String>,
    /// Kill the receiver once progress passes this fraction (0..1), None=off.
    pub kill_receiver_at: Option<f64>,
    /// Send a signal to the receiver once progress passes this fraction.
    pub signal_receiver_at: Option<(f64, i32)>,
    /// Send a signal to the sender once progress passes this fraction:
    /// (fraction, signal number e.g. SIGUSR1=10).
    pub signal_sender_at: Option<(f64, i32)>,
    /// Second signal, sent 3 s after the first (e.g. SIGUSR2 resume).
    pub signal_sender_at2: Option<(f64, i32)>,
    /// Replace the whole sender command (e.g. `resume <sid> --send`).
    pub sender_cmd: Option<Vec<String>>,
    /// Replace the whole receiver command (e.g. `resume <sid>`).
    pub receiver_cmd: Option<Vec<String>>,
    /// Passphrase written to the SENDER stdin up-front (resume --send).
    pub sender_passphrase: Option<String>,
    /// Receiver consent handling (default: `--yes`).
    pub receiver_consent: Option<Consent>,
}

pub struct PairOutcome {
    pub sender: RunResult,
    pub receiver: RunResult,
    pub passphrase: String,
    pub sid: String,
}

/// Child side: nothing to do (the harness pipes stdin).
#[cfg(unix)]
#[allow(dead_code)]
fn take_controlling_terminal() -> std::io::Result<()> {
    Ok(())
}

/// Read a child's stderr to EOF into a String. With `answer`, the line is
/// typed into the receiver's terminal as soon as a consent prompt shows up
/// (the prompt has no trailing newline, so bytes are watched, not lines).
fn spawn_err_reader(
    stderr: std::process::ChildStderr,
    shared: Option<Arc<Shared>>,
    answer: Option<String>,
) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut text = String::new();
        let mut buf = [0u8; 4096];
        let mut stderr = stderr;
        let mut answered = false;
        loop {
            let n = stderr.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            text.push_str(&String::from_utf8_lossy(&buf[..n]));
            if let (Some(shared), Some(line)) = (&shared, &answer)
                && !answered
                && text.contains("[y/N]")
            {
                answered = true;
                shared.write_to(true, line);
            }
        }
        text
    })
}

pub fn run_transfer(paths: &[&str], out_dir: &str, opts: PairOpts) -> PairOutcome {
    let mut sender_cmd = Command::new(bin_path());
    if let Some(cmd) = &opts.sender_cmd {
        sender_cmd.args(cmd);
    } else {
        sender_cmd
            .arg("send")
            .args(paths)
            .arg("--json")
            .arg("--stun")
            .arg("none")
            .args(&opts.sender_args);
    }
    sender_cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut receiver_cmd = Command::new(bin_path());
    let mut answer: Option<String> = None;
    if let Some(cmd) = &opts.receiver_cmd {
        receiver_cmd.args(cmd);
    } else {
        receiver_cmd
            .arg("receive")
            .arg("--out")
            .arg(out_dir)
            .arg("--json");
        // never skipped silently: `receiver_consent` decides how the
        // prompt is handled
        if opts.receiver_consent.is_none() {
            receiver_cmd.arg("--yes");
        }
        receiver_cmd
            .arg("--stun")
            .arg("none")
            .args(&opts.receiver_args);
    }
    // the consent answer is typed into the receiver's stdin pipe once the
    // prompt shows up on stderr (blob-1 and the passphrase lines came first)
    if let Some(Consent::Answer(line)) = &opts.receiver_consent {
        answer = Some(line.clone());
    }
    receiver_cmd.stdin(Stdio::piped());
    receiver_cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut sender = sender_cmd.spawn().expect("spawn sender");
    if let Some(pass) = &opts.sender_passphrase
        && let Some(stdin) = sender.stdin.as_mut()
    {
        let _ = writeln!(stdin, "{pass}");
        let _ = stdin.flush();
    }
    let mut receiver = receiver_cmd.spawn().expect("spawn receiver");
    let shared = Arc::new(Shared {
        rx_stdin: Mutex::new(
            receiver
                .stdin
                .take()
                .map(|s| Box::new(s) as Box<dyn Write + Send>),
        ),
        tx_stdin: Mutex::new(sender.stdin.take()),
    });
    let tx_err = spawn_err_reader(sender.stderr.take().expect("sender stderr"), None, None);
    let rx_err = spawn_err_reader(
        receiver.stderr.take().expect("receiver stderr"),
        answer.as_ref().map(|_| shared.clone()),
        answer,
    );

    type LineChan = (mpsc::SyncSender<(bool, String)>, Receiver<(bool, String)>);
    let (line_tx, line_rx): LineChan = mpsc::sync_channel(4096);
    let main_tx = line_tx.clone();

    // reader threads: (is_receiver, line)
    let spawn_reader = |child: &mut Child, is_receiver: bool, chan: bool| {
        let stdout = child.stdout.take().expect("stdout");
        let tx = line_tx.clone();
        thread::spawn(move || {
            let r = BufReader::new(stdout);
            for line in r.lines().map_while(Result::ok) {
                let _ = tx.send((is_receiver, line));
            }
            let _ = chan;
        });
    };
    spawn_reader(&mut receiver, true, true);
    spawn_reader(&mut sender, false, false);

    let mut passphrase = String::new();
    let mut sid = String::new();
    let kill_at = opts.kill_receiver_at;
    let signal_at = opts.signal_sender_at;
    let receiver_pid = receiver.id() as i32;
    let sender_pid = sender.id() as i32;
    let mut killed = false;
    let mut signaled = false;
    let sig_rx_at = opts.signal_receiver_at;
    let mut signaled_rx = false;
    let signal_at2 = opts.signal_sender_at2;

    // single routing loop
    let shared_router = shared.clone();
    let router = thread::spawn(move || {
        let mut sender_lines: Vec<String> = vec![];
        let mut receiver_lines: Vec<String> = vec![];
        while let Ok((is_receiver, line)) = line_rx.recv() {
            let parsed = serde_json::from_str::<serde_json::Value>(&line).ok();
            let ty = parsed
                .as_ref()
                .and_then(|v| v["type"].as_str())
                .unwrap_or("");
            if std::env::var("FJ_E2E_DEBUG").is_ok() {
                eprintln!("[e2e] {} {ty}", if is_receiver { "RX" } else { "TX" });
            }
            if is_receiver {
                receiver_lines.push(line.clone());
                match ty {
                    "joined" => {
                        shared_router.write_to(false, &line);
                    }
                    "blob4" => shared_router.write_to(false, &line),
                    "progress" => {
                        if let Some(done) = parsed.as_ref().unwrap()["done"].as_u64()
                            && let Some(total) = parsed.as_ref().unwrap()["total"].as_u64()
                            && total > 0
                        {
                            let frac = done as f64 / total as f64;
                            if let Some(limit) = kill_at
                                && !killed
                                && frac >= limit
                            {
                                killed = true;
                                unsafe {
                                    libc_kill(receiver_pid, 9);
                                }
                            }
                            if let Some((limit, sig)) = sig_rx_at
                                && !signaled_rx
                                && frac >= limit
                            {
                                signaled_rx = true;
                                unsafe {
                                    libc_kill(receiver_pid, sig);
                                }
                            }
                            if let Some((limit, sig)) = signal_at
                                && !signaled
                                && frac >= limit
                            {
                                signaled = true;
                                unsafe {
                                    libc_kill(sender_pid, sig);
                                }
                                // second signal fires on a timer (progress
                                // stops while paused)
                                if let Some((_, sig2)) = signal_at2 {
                                    let pid = sender_pid;
                                    thread::spawn(move || {
                                        thread::sleep(std::time::Duration::from_secs(3));
                                        unsafe {
                                            libc_kill(pid, sig2);
                                        }
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            } else {
                sender_lines.push(line.clone());
                match ty {
                    "hello" => {
                        let v = parsed.unwrap();
                        passphrase = v["passphrase"].as_str().unwrap_or("").to_string();
                        sid = v["sid"].as_str().unwrap_or("").to_string();
                        let blob1 = v["blob1"].as_str().unwrap_or("").to_string();
                        let blob1 = match opts.tamper_blob1 {
                            Some(f) => f(&blob1),
                            None => blob1,
                        };
                        let hello = serde_json::json!({"type": "hello", "blob1": blob1});
                        shared_router.write_to(true, &hello.to_string());
                        let pass = opts
                            .receiver_passphrase
                            .clone()
                            .unwrap_or_else(|| passphrase.clone());
                        shared_router.write_to(true, &pass);
                        if matches!(&opts.receiver_consent, Some(Consent::Refuse)) {
                            // nobody will answer the consent prompt: EOF the
                            // receiver's stdin so it refuses instead of waiting
                            shared_router.rx_stdin.lock().unwrap().take();
                        }
                    }
                    "blob3" => shared_router.write_to(true, &line),
                    _ => {}
                }
            }
        }
        (sender_lines, receiver_lines, passphrase, sid)
    });

    // wait for both via blocking wait-threads (try_wait proved unreliable
    // here); as soon as one exits, close BOTH stdins so the peer's blob read
    // hits EOF and fails fast instead of hanging
    let (done_tx, done_rx) = mpsc::channel::<(bool, i32)>();
    {
        let tx = done_tx.clone();
        thread::spawn(move || {
            let code = sender.wait().ok().and_then(|st| st.code()).unwrap_or(-1);
            let _ = tx.send((false, code));
        });
    }
    {
        let tx = done_tx.clone();
        thread::spawn(move || {
            let code = receiver.wait().ok().and_then(|st| st.code()).unwrap_or(-1);
            let _ = tx.send((true, code));
        });
    }
    let mut scode: Option<i32> = None;
    let mut rcode: Option<i32> = None;
    while scode.is_none() || rcode.is_none() {
        let (is_receiver, code) = done_rx.recv().unwrap_or((true, -1));
        if is_receiver {
            rcode = Some(code);
        } else {
            scode = Some(code);
        }
        shared.close_all();
    }
    let (scode, rcode) = (scode.unwrap_or(-1), rcode.unwrap_or(-1));
    if std::env::var("FJ_E2E_DEBUG").is_ok() {
        eprintln!("[e2e] children exited: sender={scode} receiver={rcode}");
    }
    drop(main_tx);
    drop(line_tx);
    let _ = killed;

    if std::env::var("FJ_E2E_DEBUG").is_ok() {
        eprintln!("[e2e] joining router");
    }
    let (sender_lines, receiver_lines, passphrase, sid) = router.join().unwrap();
    if std::env::var("FJ_E2E_DEBUG").is_ok() {
        eprintln!("[e2e] router joined, returning");
    }
    // stderr readers end at EOF, i.e. once their child is gone
    let s_err = tx_err.join().unwrap_or_default();
    let r_err = rx_err.join().unwrap_or_default();
    PairOutcome {
        sender: RunResult {
            code: Some(scode),
            stdout: sender_lines,
            stderr: s_err,
        },
        receiver: RunResult {
            code: Some(rcode),
            stdout: receiver_lines,
            stderr: r_err,
        },
        passphrase,
        sid,
    }
}

/// Read stderr of a finished child is not possible post-wait with piped
/// stderr; tests that need stderr assertions spawn their own processes.
#[cfg(target_os = "linux")]
unsafe fn libc_kill(pid: i32, sig: i32) {
    // SAFETY: signals the pid this test spawned
    unsafe {
        libc::kill(pid, sig);
    }
}

#[cfg(not(target_os = "linux"))]
unsafe fn libc_kill(pid: i32, sig: i32) {
    let _ = (pid, sig);
}

/// Path to the freshly built `fj-relay` binary (same profile resolution).
pub fn relay_bin_path() -> String {
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/../target");
    for prof in ["release", "debug"] {
        let p = format!("{base}/{prof}/fj-relay");
        if std::path::Path::new(&p).exists() {
            return p;
        }
    }
    format!("{base}/release/fj-relay")
}

pub fn sha256_file(path: &str) -> String {
    use sha2::Digest;
    let mut f = std::fs::File::open(path).unwrap();
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    hex::encode(h.finalize())
}
