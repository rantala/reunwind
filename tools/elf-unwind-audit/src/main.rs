// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
mod analyze;
mod cfi;
mod ehabi;
mod elf;
mod exidx;
mod image;
mod oracle;
mod regs;
mod report;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use analyze::Opts;
use report::{Rec, Summary};

/// Per worker thread: when its current file started, the worker pid, and the file.
type Busy = Mutex<Vec<Option<(Instant, u32, PathBuf)>>>;

/// Line a worker prints after the records of each file.
const DONE: &str = "\u{0}DONE";

const USAGE: &str = "\
usage: elf-unwind-audit scan [options] PATH...
       elf-unwind-audit file [options] FILE...      (analyze in-process, print records)
       elf-unwind-audit summarize --label L RECORDS.tsv
options:
  --jobs N               worker processes (default: available parallelism)
  --root DIR             root of the scanned file system (for /usr/lib/debug lookups)
  --label NAME           label for the summary (default: first PATH)
  --out DIR              write records.tsv and summary.txt here (default: .)
  --readelf BIN          readelf for the differential check (default: readelf)
  --no-readelf           skip readelf
  --llvm BIN             llvm-dwarfdump for the differential check (repeatable;
                         default: llvm-dwarfdump-21 when present)
  --no-llvm              skip llvm-dwarfdump
  --timeout SECS         oracle timeout per file (default 600)
  --oracle-max-size B    skip oracles for files larger than B bytes (default 1 GiB)
  --file-timeout SECS    kill a worker stuck on one file for this long (default 3600)
  --no-dedup             keep identical copies with the same build ID
exit status:
  0  every file was read. Findings, and files that are not valid ELF, are in the records
  1  a file was not analyzed, a worker died, input records were malformed, or writing failed
  2  bad usage";

struct Cli {
    mode: String,
    jobs: usize,
    label: Option<String>,
    out: PathBuf,
    opts: Opts,
    file_timeout: u64,
    dedup: bool,
    paths: Vec<PathBuf>,
}

fn which(bin: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
}

/// A number over 0. `timeout 0` would run an oracle without a limit.
fn positive(option: &str, value: &str) -> Result<u64, String> {
    match value.parse() {
        Ok(0) => Err(format!("{option} must be over 0")),
        Ok(value) => Ok(value),
        Err(e) => Err(format!("{option}: {e}")),
    }
}

fn parse_args() -> Result<Option<Cli>, String> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().ok_or(USAGE)?.into_string().map_err(|_| USAGE)?;
    if matches!(mode.as_str(), "-h" | "--help") {
        return Ok(None);
    }
    let mut cli = Cli {
        mode,
        jobs: std::thread::available_parallelism().map_or(4, |n| n.get()),
        label: None,
        out: PathBuf::from("."),
        opts: Opts {
            root: None,
            readelf: which("readelf").then(|| "readelf".to_string()),
            llvm: Vec::new(),
            oracle_timeout: 600,
            oracle_max_size: 1 << 30,
        },
        file_timeout: 3600,
        dedup: true,
        paths: Vec::new(),
    };
    let mut llvm_given = false;
    let mut no_llvm = false;
    while let Some(arg) = args.next() {
        let option = arg.to_str().unwrap_or_default();
        let mut val = || args.next().ok_or_else(|| format!("{option} needs a value"));
        let mut text = || {
            val()?
                .into_string()
                .map_err(|_| format!("{option} needs a UTF-8 value"))
        };
        match option {
            "--jobs" => {
                cli.jobs = text()?.parse().map_err(|e| format!("--jobs: {e}"))?;
                if cli.jobs == 0 || cli.jobs > 1024 {
                    return Err(format!(
                        "--jobs must be between 1 and 1024, got {}\n{USAGE}",
                        cli.jobs
                    ));
                }
            }
            "--root" => cli.opts.root = Some(PathBuf::from(val()?)),
            "--label" => cli.label = Some(text()?),
            "--out" => cli.out = PathBuf::from(val()?),
            "--readelf" => cli.opts.readelf = Some(text()?),
            "--no-readelf" => cli.opts.readelf = None,
            "--llvm" => {
                cli.opts.llvm.push(text()?);
                llvm_given = true;
            }
            "--no-llvm" => no_llvm = true,
            "--timeout" => cli.opts.oracle_timeout = positive(option, &text()?)?,
            "--oracle-max-size" => cli.opts.oracle_max_size = positive(option, &text()?)?,
            "--file-timeout" => cli.file_timeout = positive(option, &text()?)?,
            "--no-dedup" => cli.dedup = false,
            "-h" | "--help" => return Ok(None),
            "--" => {
                cli.paths.extend(args.map(PathBuf::from));
                break;
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}\n{USAGE}")),
            _ => cli.paths.push(PathBuf::from(arg)),
        }
    }
    if !llvm_given && which("llvm-dwarfdump-21") {
        cli.opts.llvm.push("llvm-dwarfdump-21".into());
    }
    if no_llvm {
        cli.opts.llvm.clear();
    }
    Ok(Some(cli))
}

/// Path shown in records: relative to `--root`, with a leading `/`.
fn display_path(path: &Path, root: Option<&Path>) -> String {
    match root.and_then(|r| path.strip_prefix(r).ok()) {
        Some(rel) => format!("/{}", rel.display()),
        None => path.display().to_string(),
    }
}

fn main() {
    let cli = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => {
            println!("{USAGE}");
            return;
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let rc = match cli.mode.as_str() {
        "worker" => exit_status("worker", worker(&cli.opts)),
        "file" => exit_status("write records", print_files(&cli)),
        "scan" => scan(&cli),
        "summarize" => summarize(&cli),
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    std::process::exit(rc);
}

/// 0, or 1 after reporting that `what` failed.
fn exit_status(what: &str, result: std::io::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("elf-unwind-audit: {what}: {e}");
            1
        }
    }
}

/// Analyze the named files in this process and print their records.
fn print_files(cli: &Cli) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    for p in &cli.paths {
        let shown = display_path(p, cli.opts.root.as_deref());
        for r in analyze::analyze_file(p, &cli.opts) {
            writeln!(out, "{}", r.to_line(&shown))?;
        }
    }
    out.flush()
}

/// Worker loop: one NUL-delimited path on stdin, records then [`DONE`] on stdout.
fn worker(opts: &Opts) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for path in stdin.lock().split(0) {
        let path = PathBuf::from(OsString::from_vec(path?));
        let shown = display_path(&path, opts.root.as_deref());
        for r in analyze::analyze_file(&path, opts) {
            writeln!(out, "{}", r.to_line(&shown))?;
        }
        writeln!(out, "{DONE}")?;
        out.flush()?;
    }
    Ok(())
}

/// Recursively collect regular ELF files under `paths`, skipping symlinks and hard links
/// to files already seen. Returns the files and counts of unreadable entries.
fn collect(paths: &[PathBuf]) -> (Vec<(PathBuf, u64)>, BTreeMap<String, u64>) {
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut out = Vec::new();
    let mut skipped: BTreeMap<String, u64> = BTreeMap::new();
    let bump = |skipped: &mut BTreeMap<String, u64>, key: &str| {
        *skipped.entry(key.to_string()).or_default() += 1;
    };
    let mut stack: Vec<PathBuf> = paths.to_vec();
    while let Some(p) = stack.pop() {
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            bump(&mut skipped, "collect:skipped-vanished-or-unreadable");
            continue;
        };
        if md.is_dir() {
            match std::fs::read_dir(&p) {
                Ok(rd) => {
                    for e in rd {
                        match e {
                            Ok(e) => stack.push(e.path()),
                            Err(_) => bump(&mut skipped, "collect:skipped-unreadable-dir-entry"),
                        }
                    }
                }
                Err(_) => bump(&mut skipped, "collect:skipped-unreadable-dir"),
            }
            continue;
        }
        if !md.is_file() || md.len() < 52 || !seen.insert((md.dev(), md.ino())) {
            continue;
        }
        let mut head = [0u8; 4];
        if File::open(&p)
            .and_then(|mut f| f.read_exact(&mut head))
            .is_ok()
            && elf::is_elf_magic(&head)
        {
            out.push((p, md.len()));
        }
    }
    (out, skipped)
}

struct WorkerProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr_path: PathBuf,
}

fn spawn_worker(cli: &Cli, idx: usize) -> std::io::Result<WorkerProc> {
    let exe = std::env::current_exe()?;
    let stderr_path = cli.out.join(format!("worker-{idx}.stderr"));
    let err = File::options()
        .create(true)
        .append(true)
        .open(&stderr_path)?;
    let mut cmd = Command::new(exe);
    cmd.arg("worker")
        .arg("--timeout")
        .arg(cli.opts.oracle_timeout.to_string())
        .arg("--oracle-max-size")
        .arg(cli.opts.oracle_max_size.to_string());
    if let Some(r) = &cli.opts.root {
        cmd.arg("--root").arg(r);
    }
    match &cli.opts.readelf {
        Some(r) => cmd.arg("--readelf").arg(r),
        None => cmd.arg("--no-readelf"),
    };
    if cli.opts.llvm.is_empty() {
        cmd.arg("--no-llvm");
    }
    for l in &cli.opts.llvm {
        cmd.arg("--llvm").arg(l);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(err))
        .spawn()?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("stdin"))?;
    let stdout = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("stdout"))?,
    );
    Ok(WorkerProc {
        child,
        stdin,
        stdout,
        stderr_path,
    })
}

fn stderr_tail(p: &Path) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let mut s = Vec::new();
    if let Ok(mut f) = std::fs::File::open(p) {
        // Read only the last few KiB instead of loading the whole diagnostics file.
        let start = f
            .metadata()
            .map(|m| m.len().saturating_sub(4096))
            .unwrap_or(0);
        if f.seek(SeekFrom::Start(start)).is_ok() {
            let _ = f.read_to_end(&mut s);
        }
    }
    let tail = &s[s.len().saturating_sub(600)..];
    String::from_utf8_lossy(tail).replace('\n', " | ")
}

/// A stripped file can keep the original build ID. Compare contents only for
/// matching IDs and lengths, without blocking workers handling other IDs.
type Candidates = Arc<Mutex<Vec<PathBuf>>>;
type SeenFiles = Mutex<HashMap<(Vec<u8>, u64), Candidates>>;

fn is_duplicate(path: &Path, ids: &SeenFiles) -> bool {
    let Ok(elf) = elf::Elf::open(path) else {
        return false;
    };
    let Some(id) = elf.build_id().filter(|id| !id.is_empty()) else {
        return false;
    };
    let candidates = ids
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry((id, elf.file_size))
        .or_default()
        .clone();
    let mut paths = candidates.lock().unwrap_or_else(|e| e.into_inner());
    // On a read error let the worker report the file as usual.
    if paths
        .iter()
        .any(|other| same_contents(path, other, elf.file_size).unwrap_or(false))
    {
        return true;
    }
    paths.push(path.to_owned());
    false
}

fn same_contents(a: &Path, b: &Path, mut remaining: u64) -> std::io::Result<bool> {
    let (mut a, mut b) = (File::open(a)?, File::open(b)?);
    let (mut left, mut right) = ([0; 16384], [0; 16384]);
    while remaining > 0 {
        let n = remaining.min(left.len() as u64) as usize;
        a.read_exact(&mut left[..n])?;
        b.read_exact(&mut right[..n])?;
        if left[..n] != right[..n] {
            return Ok(false);
        }
        remaining -= n as u64;
    }
    Ok(a.read(&mut left[..1])? == 0 && b.read(&mut right[..1])? == 0)
}

fn scan(cli: &Cli) -> i32 {
    if let Err(e) = std::fs::create_dir_all(&cli.out) {
        eprintln!("create {}: {e}", cli.out.display());
        return 1;
    }
    let rec_path = cli.out.join("records.tsv");
    let mut recs = match File::create(&rec_path) {
        Ok(f) => BufWriter::new(f),
        Err(e) => {
            eprintln!("create {}: {e}", rec_path.display());
            return 1;
        }
    };
    let t0 = Instant::now();
    let (mut files, collect_skipped) = collect(&cli.paths);
    files.sort_by_key(|f| std::cmp::Reverse(f.1));
    let total = files.len();
    eprintln!(
        "elf-unwind-audit: {total} ELF files under {} path(s), {} jobs",
        cli.paths.len(),
        cli.jobs
    );
    let queue: Arc<Mutex<VecDeque<PathBuf>>> =
        Arc::new(Mutex::new(files.into_iter().map(|(p, _)| p).collect()));
    let ids = Arc::new(SeenFiles::default());
    let (tx, rx) = mpsc::channel::<String>();
    for (key, value) in &collect_skipped {
        let _ = tx.send(
            Rec::Count {
                key: key.clone(),
                value: *value,
            }
            .to_line("/"),
        );
    }
    let busy: Arc<Busy> = Arc::new(Mutex::new(vec![None; cli.jobs]));

    std::thread::scope(|s| {
        for idx in 0..cli.jobs {
            let queue = Arc::clone(&queue);
            let ids = Arc::clone(&ids);
            let busy = Arc::clone(&busy);
            let tx = tx.clone();
            s.spawn(move || worker_thread(cli, idx, &queue, &ids, &busy, &tx));
        }
        drop(tx);
        // Watchdog: kill workers stuck on one file.
        let busy_w = Arc::clone(&busy);
        let limit = Duration::from_secs(cli.file_timeout);
        // Dropping the sender ends the watchdog at once.
        let (stop, stopped) = mpsc::channel::<()>();
        s.spawn(move || {
            while stopped.recv_timeout(Duration::from_secs(5))
                == Err(mpsc::RecvTimeoutError::Timeout)
            {
                let b = busy_w.lock().unwrap_or_else(|e| e.into_inner());
                for (start, pid, path) in b.iter().flatten() {
                    if start.elapsed() > limit {
                        eprintln!(
                            "elf-unwind-audit: killing worker {pid} on {}",
                            path.display()
                        );
                        let _ = Command::new("kill").arg("-9").arg(pid.to_string()).status();
                    }
                }
            }
        });

        let label = cli.label.clone().unwrap_or_else(|| {
            cli.paths
                .first()
                .map_or_else(|| "scan".into(), |p| p.display().to_string())
        });
        let mut summary = Summary::default();
        let mut done = 0usize;
        // The first write error, and records that say that a worker died.
        let mut written = Ok(());
        let mut crashes = 0u64;
        let mut last = Instant::now();
        for line in rx {
            if line == DONE {
                done += 1;
                if last.elapsed() > Duration::from_secs(30) {
                    eprintln!(
                        "elf-unwind-audit: {done}/{total} files, {:.0}s",
                        t0.elapsed().as_secs_f64()
                    );
                    last = Instant::now();
                }
                continue;
            }
            if written.is_ok() {
                written = writeln!(recs, "{line}");
            }
            if let Some((p, r)) = Rec::from_line(&line) {
                if matches!(&r, Rec::Count { key, .. } if key == "worker-crash") {
                    crashes += 1;
                }
                summary.add(&p, &r);
            }
        }
        drop(stop);
        // Every sender is gone, so files are left only if no worker could be started.
        let left = std::mem::take(&mut *queue.lock().unwrap_or_else(|e| e.into_inner()));
        for path in &left {
            let shown = display_path(path, cli.opts.root.as_deref());
            let rec = Rec::Error {
                msg: "not analyzed: cannot spawn a worker".into(),
            };
            if written.is_ok() {
                written = writeln!(recs, "{}", rec.to_line(&shown));
            }
            summary.add(&shown, &rec);
        }
        written = written.and_then(|()| recs.flush());
        let sum_path = cli.out.join("summary.txt");
        let summarized = std::fs::write(&sum_path, summary.render(&label));
        let write = |path: &Path| format!("write {}", path.display());
        let mut rc =
            exit_status(&write(&rec_path), written).max(exit_status(&write(&sum_path), summarized));
        eprintln!(
            "elf-unwind-audit: {done} files in {:.0}s; results in {} and {}",
            t0.elapsed().as_secs_f64(),
            rec_path.display(),
            sum_path.display()
        );
        if done != total {
            eprintln!("elf-unwind-audit: {} files not analyzed", total - done);
            rc = 1;
        }
        if crashes > 0 {
            eprintln!("elf-unwind-audit: workers died on {crashes} files");
            rc = 1;
        }
        rc
    })
}

fn worker_thread(
    cli: &Cli,
    idx: usize,
    queue: &Mutex<VecDeque<PathBuf>>,
    ids: &SeenFiles,
    busy: &Busy,
    tx: &mpsc::Sender<String>,
) {
    let mut w: Option<WorkerProc> = None;
    loop {
        // Start the worker before taking a file, so that a failure leaves the queue to the
        // other threads. The supervisor accounts for files that none of them took.
        if w.is_none() && !queue.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
            match spawn_worker(cli, idx) {
                Ok(p) => w = Some(p),
                Err(e) => {
                    eprintln!("elf-unwind-audit: cannot spawn worker: {e}");
                    return;
                }
            }
        }
        let next = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
        let Some(path) = next else { break };
        let shown = display_path(&path, cli.opts.root.as_deref());
        if cli.dedup && is_duplicate(&path, ids) {
            if tx
                .send(
                    Rec::Count {
                        key: "dedup:skipped-same-build-id".into(),
                        value: 1,
                    }
                    .to_line(&shown),
                )
                .is_err()
                || tx.send(DONE.into()).is_err()
            {
                break;
            }
            continue;
        }
        let Some(proc_) = w.as_mut() else { return };
        if let Some(slot) = busy.lock().unwrap_or_else(|e| e.into_inner()).get_mut(idx) {
            *slot = Some((Instant::now(), proc_.child.id(), path.clone()));
        }
        // Unix paths cannot contain NUL, so every path can use the same framing.
        let sent = proc_
            .stdin
            .write_all(path.as_os_str().as_bytes())
            .and_then(|_| proc_.stdin.write_all(b"\0"))
            .and_then(|_| proc_.stdin.flush());
        let mut finished = sent.is_ok();
        if finished {
            finished = false;
            let mut line = String::new();
            loop {
                line.clear();
                // Cap one record line so a worker cannot exhaust supervisor memory
                // with a single giant line (records embed producer-controlled text).
                const MAX_RECORD_LINE: u64 = 1 << 20;
                let mut limited = proc_.stdout.by_ref().take(MAX_RECORD_LINE);
                match limited.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line.len() as u64 >= MAX_RECORD_LINE && !line.ends_with('\n') {
                            let _ = tx.send(
                                Rec::Error {
                                    msg: "worker record line exceeds 1 MiB cap".into(),
                                }
                                .to_line(&shown),
                            );
                            break;
                        }
                        let l = line.trim_end_matches('\n');
                        if l == DONE {
                            finished = true;
                            break;
                        }
                        if tx.send(l.to_string()).is_err() {
                            break;
                        }
                    }
                }
            }
        }
        if let Some(slot) = busy.lock().unwrap_or_else(|e| e.into_inner()).get_mut(idx) {
            *slot = None;
        }
        if !finished {
            // The worker died on this file: a panic (abort), a signal, or the watchdog.
            let _ = proc_.child.kill();
            let status = proc_.child.wait();
            let tail = stderr_tail(&proc_.stderr_path);
            if tx
                .send(
                    Rec::Error {
                        msg: format!("worker died ({status:?}): {tail}"),
                    }
                    .to_line(&shown),
                )
                .is_err()
                || tx
                    .send(
                        Rec::Count {
                            key: "worker-crash".into(),
                            value: 1,
                        }
                        .to_line(&shown),
                    )
                    .is_err()
            {
                break;
            }
            let _ = std::fs::write(&proc_.stderr_path, b"");
            w = None;
        }
        if tx.send(DONE.into()).is_err() {
            break;
        }
    }
    if let Some(mut p) = w {
        drop(p.stdin);
        let _ = p.child.wait();
    }
}

/// Re-aggregate an existing records file.
fn summarize(cli: &Cli) -> i32 {
    let mut summary = Summary::default();
    let mut rc = 0;
    for p in &cli.paths {
        let lines = match File::open(p) {
            Ok(f) => BufReader::new(f).split(b'\n'),
            Err(e) => {
                eprintln!("cannot open {}: {e}", p.display());
                return 1;
            }
        };
        let mut malformed = 0u64;
        for line in lines {
            let line = match line {
                Ok(line) => line,
                Err(e) => {
                    eprintln!("read {}: {e}", p.display());
                    rc = 1;
                    break;
                }
            };
            match std::str::from_utf8(&line).ok().and_then(Rec::from_line) {
                Some((path, r)) => summary.add(&path, &r),
                None => malformed += 1,
            }
        }
        if malformed > 0 {
            eprintln!("{}: {malformed} malformed lines", p.display());
            rc = 1;
        }
    }
    let text = summary.render(cli.label.as_deref().unwrap_or("records"));
    let mut out = std::io::stdout().lock();
    let printed = out.write_all(text.as_bytes()).and_then(|()| out.flush());
    rc.max(exit_status("write summary", printed))
}
