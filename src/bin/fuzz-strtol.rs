use diff_fuzzing::{
    coverage::{Feedback, read_edges},
    read_strtol_result,
};
use std::{
    env,
    error::Error,
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const GENERATOR: &str = "splitmix64-strtol-v1";
struct Config {
    seed: u64,
    cases: usize,
    max_len: usize,
    timeout_ms: u64,
    shrink: usize,
    workers: PathBuf,
    output: PathBuf,
    replay: Option<PathBuf>,
    coverage: bool,
    corpus: Option<PathBuf>,
}
fn config() -> Result<Config> {
    let mut c = Config {
        seed: 42,
        cases: 10000,
        max_len: 1024,
        timeout_ms: 1000,
        shrink: 0,
        workers: "build/workers".into(),
        output: "build/results/strtol".into(),
        replay: None,
        coverage: false,
        corpus: None,
    };
    let mut args = env::args().skip(1);
    while let Some(key) = args.next() {
        if key == "--coverage" {
            c.coverage = true;
            continue;
        }
        if key == "--help" {
            println!(
                "fuzz-strtol [--seed N] [--cases N] [--max-len N] [--timeout-ms N] [--shrink N] [--workers DIR] [--output DIR] [--replay INPUT] [--coverage] [--corpus DIR]"
            );
            std::process::exit(0);
        }
        let value = args.next().ok_or("Missing option value")?;
        match key.as_str() {
            "--seed" => c.seed = value.parse()?,
            "--cases" => c.cases = value.parse()?,
            "--max-len" => c.max_len = value.parse()?,
            "--timeout-ms" => c.timeout_ms = value.parse()?,
            "--shrink" => c.shrink = value.parse()?,
            "--workers" => c.workers = value.into(),
            "--output" => c.output = value.into(),
            "--replay" => c.replay = Some(value.into()),
            "--corpus" => c.corpus = Some(value.into()),
            _ => return Err(format!("Unknown option: {key}").into()),
        }
    }
    if c.cases == 0 || c.max_len > 1_048_576 || c.timeout_ms == 0 {
        return Err("Require cases > 0, max-len <= 1048576, timeout-ms > 0".into());
    }
    if c.corpus.is_some() && (!c.coverage || c.replay.is_some()) {
        return Err("--corpus requires --coverage and cannot be combined with --replay".into());
    }
    c.workers = fs::canonicalize(&c.workers)?;
    Ok(c)
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn pick(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}
fn generate(rng: &mut Rng, index: usize, max_len: usize) -> Vec<u8> {
    let boundaries: &[&[u8]] = &[
        b"",
        b" ",
        b"+",
        b"-",
        b"0",
        b"0x",
        b"0x2a!",
        b"077",
        b"0b10",
        b" -17tail",
        b"9223372036854775806",
        b"9223372036854775807",
        b"9223372036854775808",
        b"-9223372036854775808",
        b"-9223372036854775809",
        b"999999999999999999999999999999",
        b"\t\n\r\x0b\x0c+42z",
        b"\xff42",
    ];
    let bases: Vec<usize> = std::iter::once(0).chain(2..=36).collect();
    let (base, mut bytes) = if index < boundaries.len() * bases.len() {
        (
            bases[index / boundaries.len()],
            boundaries[index % boundaries.len()].to_vec(),
        )
    } else {
        let base = bases[rng.pick(bases.len())];
        let length = rng.pick(max_len + 1);
        let alphabet = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ +-\t\n\r";
        let mode = rng.pick(3);
        let mut bytes = Vec::with_capacity(length);
        for _ in 0..length {
            bytes.push(match mode {
                0 => (rng.pick(255) + 1) as u8,
                1 => b'0' + rng.pick(10) as u8,
                _ => alphabet[rng.pick(alphabet.len())],
            });
        }
        (base, bytes)
    };
    bytes.truncate(max_len);
    let mut input = format!("{base}\n").into_bytes();
    input.extend(bytes);
    input
}
fn payload_offset(input: &[u8]) -> Result<usize> {
    let end = input
        .iter()
        .position(|b| *b == b'\n')
        .ok_or("Missing base line")?;
    if !(1..=2).contains(&end)
        || !input[..end].iter().all(u8::is_ascii_digit)
        || input[end + 1..].contains(&0)
    {
        return Err("Invalid input protocol".into());
    }
    let base: u8 = std::str::from_utf8(&input[..end])?.parse()?;
    if base == 1 || base > 36 {
        return Err("Invalid base".into());
    }
    Ok(end + 1)
}
fn mutate(rng: &mut Rng, parent: &[u8], max_len: usize) -> Vec<u8> {
    let offset = payload_offset(parent).expect("validated corpus");
    let mut prefix = parent[..offset].to_vec();
    let mut bytes = parent[offset..].to_vec();
    for _ in 0..1 + rng.pick(4) {
        match rng.pick(6) {
            0 => {
                let n = rng.pick(36);
                let base = if n == 0 { 0 } else { n + 1 };
                prefix = format!("{base}\n").into_bytes();
            }
            1 if !bytes.is_empty() => {
                let i = rng.pick(bytes.len());
                bytes.remove(i);
            }
            2 if bytes.len() < max_len => {
                let i = rng.pick(bytes.len() + 1);
                bytes.insert(i, (rng.pick(255) + 1) as u8);
            }
            3 if !bytes.is_empty() => {
                let i = rng.pick(bytes.len());
                bytes[i] = (rng.pick(255) + 1) as u8;
            }
            4 => {
                let tokens: &[&[u8]] = &[
                    b"0x",
                    b"0",
                    b"+",
                    b"-",
                    b" ",
                    b"9223372036854775808",
                    b"18446744073709551616",
                    b"abcdefghijklmnopqrstuvwxyz",
                    b"999999999999999999999999999999",
                ];
                let token = tokens[rng.pick(tokens.len())];
                let i = rng.pick(bytes.len() + 1);
                bytes.splice(i..i, token.iter().copied());
            }
            _ if !bytes.is_empty() && bytes.len() < max_len => {
                let i = rng.pick(bytes.len());
                let byte = bytes[i];
                let n = 1 + rng.pick(32);
                bytes.splice(i..i, std::iter::repeat_n(byte, n));
            }
            _ => {}
        }
        bytes.truncate(max_len);
    }
    prefix.extend(bytes);
    prefix
}
fn load_corpus(c: &Config) -> Result<Vec<Vec<u8>>> {
    let mut seeds = Vec::new();
    if let Some(path) = &c.corpus {
        let mut files: Vec<_> = fs::read_dir(path)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<std::io::Result<_>>()?;
        files.sort();
        for path in files {
            if path.extension().is_some_and(|ext| ext == "input") {
                let input = fs::read(path)?;
                let offset = payload_offset(&input)?;
                if input.len() - offset > c.max_len {
                    return Err("Corpus input exceeds --max-len".into());
                }
                seeds.push(input);
            }
        }
        if seeds.is_empty() {
            return Err("No .input files in corpus".into());
        }
    }
    Ok(seeds)
}
// Workers do not fork. File-backed streams avoid pipe deadlocks; timed-out
// children are killed and reaped before testing the next input.
fn execute(c: &Config, dir: &Path, input: &[u8]) -> Result<Option<String>> {
    let offset = payload_offset(input)?;
    fs::write(dir.join("input"), input)?;
    let mut failures = Vec::new();
    let mut results = Vec::new();
    for lib in ["musl", "glibc"] {
        let trace = dir.join(format!("{lib}.coverage"));
        if trace.exists() {
            fs::remove_file(&trace)?;
        }
        let mut command = Command::new(c.workers.join(lib));
        if c.coverage {
            command.env("DIFF_COVERAGE_FILE", &trace);
        } else {
            command.env_remove("DIFF_COVERAGE_FILE");
        }
        let child = command
            .arg("--strtol")
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .stdin(Stdio::from(File::open(dir.join("input"))?))
            .stdout(Stdio::from(File::create(dir.join(format!("{lib}.tsv")))?))
            .stderr(Stdio::from(File::create(
                dir.join(format!("{lib}.stderr")),
            )?))
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(error) => {
                fs::write(
                    dir.join(format!("{lib}.status")),
                    format!("spawn error: {error}\n"),
                )?;
                failures.push(format!("{lib}:environment"));
                continue;
            }
        };
        let started = Instant::now();
        let mut timed_out = false;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if started.elapsed() >= std::time::Duration::from_millis(c.timeout_ms) {
                // Recheck before sending SIGKILL to avoid mislabeling an exited worker.
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                timed_out = true;
                let _ = child.kill();
                break child.wait()?;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        fs::write(
            dir.join(format!("{lib}.status")),
            format!("{status}; timed_out={timed_out}\n"),
        )?;
        if timed_out || !status.success() {
            let category = if timed_out {
                "timeout"
            } else if status.code().is_none() {
                "crash"
            } else {
                "exit"
            };
            failures.push(format!("{lib}:{category}"));
            continue;
        }
        if c.coverage && read_edges(&trace).is_err() {
            failures.push(format!("{lib}:coverage"));
            continue;
        }
        match read_strtol_result(&dir.join(format!("{lib}.tsv"))) {
            Ok(value) if value.1 <= input.len() - offset => results.push(value),
            _ => failures.push(format!("{lib}:protocol")),
        }
    }
    if !failures.is_empty() {
        return Ok(Some(failures.join(",")));
    }
    let a = results[0];
    let b = results[1];
    let mut fields = Vec::new();
    if a.0 != b.0 {
        fields.push("value");
    }
    if a.1 != b.1 {
        fields.push("consumed");
    }
    if a.2 != b.2 {
        fields.push("range");
    }
    Ok((!fields.is_empty()).then(|| format!("difference:{}", fields.join(","))))
}
fn capture(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        _ => "unavailable".into(),
    }
}
fn quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}
fn shrink(c: &Config, dir: &Path, original: &[u8], category: &str) -> Result<()> {
    if c.shrink == 0
        || category.contains("timeout")
        || category.contains("environment")
        || category.contains("coverage")
    {
        return Ok(());
    }
    let trial = dir.join("shrink-trial");
    fs::create_dir(&trial)?;
    let offset = payload_offset(original)?;
    let mut best = original.to_vec();
    let mut attempts = 0;
    let mut chunk = (best.len() - offset).max(1);
    while chunk > 0 && attempts < c.shrink {
        let mut pos = offset;
        while pos < best.len() && attempts < c.shrink {
            let mut candidate = best.clone();
            candidate.drain(pos..(pos + chunk).min(best.len()));
            attempts += 1;
            if execute(c, &trial, &candidate)?.as_deref() == Some(category) {
                best = candidate;
            } else {
                pos += chunk;
            }
        }
        chunk /= 2;
    }
    for pos in offset..best.len() {
        for byte in *b"01 +-" {
            if attempts >= c.shrink {
                break;
            }
            if byte >= best[pos] {
                continue;
            }
            let mut candidate = best.clone();
            candidate[pos] = byte;
            attempts += 1;
            if execute(c, &trial, &candidate)?.as_deref() == Some(category) {
                best = candidate;
            }
        }
    }
    fs::write(dir.join("minimized.input"), &best)?;
    fs::write(
        dir.join("shrink.txt"),
        format!(
            "attempts={attempts}\noriginal_bytes={}\nminimized_bytes={}\n",
            original.len(),
            best.len()
        ),
    )?;
    fs::remove_dir_all(trial)?;
    println!(
        "Minimized replay: target/debug/fuzz-strtol --workers {} --timeout-ms {} --replay {}{}",
        quote(&c.workers),
        c.timeout_ms,
        quote(&dir.join("minimized.input")),
        if c.coverage { " --coverage" } else { "" }
    );
    Ok(())
}
fn main() -> Result<()> {
    let c = config()?;
    for lib in ["musl", "glibc"] {
        if !c.workers.join(lib).is_file() {
            return Err(format!("Missing worker: {lib}").into());
        }
    }
    let replay = c.replay.as_ref().map(fs::read).transpose()?;
    if let Some(input) = &replay {
        payload_offset(input)?;
    }
    let seeds = load_corpus(&c)?;
    fs::create_dir_all(&c.output)?;
    let dir = c.output.join(format!(
        "run-{}-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        std::process::id()
    ));
    fs::create_dir(&dir)?;
    let mut meta = format!(
        "generator={GENERATOR}\npolicy=strtol-v1\nseed={}\ncases={}\nmax_len={}\ntimeout_ms={}\nshrink_budget={}\nworkers={}\nlocale=C\ntimezone=UTC\nproject_revision={}\nproject_status={}\nmusl_revision={}\nglibc_revision={}\n",
        c.seed,
        c.cases,
        c.max_len,
        c.timeout_ms,
        c.shrink,
        c.workers.display(),
        capture("git", &["rev-parse", "HEAD"]),
        capture("git", &["status", "--porcelain"]),
        capture("git", &["-C", "references/musl", "rev-parse", "HEAD"]),
        capture("git", &["-C", "references/glibc", "rev-parse", "HEAD"])
    );
    meta.push_str(&format!(
        "mode={}\nreplay_source={}\n",
        if replay.is_some() {
            "replay"
        } else {
            "generate"
        },
        c.replay
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    ));
    for lib in ["musl", "glibc"] {
        meta.push_str(&format!(
            "{lib}_sha256={}\n",
            capture(
                "sha256sum",
                &[c.workers.join(lib).to_str().ok_or("Non-UTF8 worker path")?]
            )
        ));
    }
    meta.push_str(&format!(
        "coverage={}\nfeedback=exact-pc-transitions-v1\nmutator=strtol-v1\nimported_seeds={}\n",
        c.coverage,
        seeds.len()
    ));
    if !seeds.is_empty() {
        fs::create_dir(dir.join("imported"))?;
        for (i, input) in seeds.iter().enumerate() {
            fs::write(
                dir.join("imported").join(format!("seed-{i:08}.input")),
                input,
            )?;
        }
    }
    if c.coverage {
        let manifest = c.workers.parent().unwrap().join("instrumentation.json");
        if manifest.exists() {
            fs::copy(manifest, dir.join("instrumentation.json"))?;
        }
    }
    fs::write(dir.join("metadata.txt"), &meta)?;
    let started = Instant::now();
    let mut rng = Rng(c.seed);
    let count = if replay.is_some() { 1 } else { c.cases };
    let mut feedback = Feedback::default();
    for index in 0..count {
        let (input, origin) = if let Some(input) = &replay {
            (input.clone(), "replay")
        } else if index < seeds.len() {
            (seeds[index].clone(), "import")
        } else if c.coverage
            && index >= seeds.len() + 648
            && !feedback.corpus.is_empty()
            && rng.pick(10) != 0
        {
            let parent = rng.pick(feedback.corpus.len());
            (
                mutate(&mut rng, &feedback.corpus[parent], c.max_len),
                "mutation",
            )
        } else {
            (
                generate(&mut rng, index - seeds.len(), c.max_len),
                "generated",
            )
        };
        if let Some(category) = execute(&c, &dir, &input)? {
            meta.push_str(&format!(
                "case_index={index}\nfailure={category}\nelapsed_seconds={}\n",
                started.elapsed().as_secs_f64()
            ));
            fs::write(dir.join("metadata.txt"), meta)?;
            eprintln!(
                "FAIL case {index}: {category}\nSaved: {}\nReplay: target/debug/fuzz-strtol --workers {} --timeout-ms {} --replay {}{}",
                dir.display(),
                quote(&c.workers),
                c.timeout_ms,
                quote(&dir.join("input")),
                if c.coverage { " --coverage" } else { "" }
            );
            fs::write(
                dir.join("replay.txt"),
                format!(
                    "target/debug/fuzz-strtol --workers {} --timeout-ms {} --replay {}{}\n",
                    quote(&c.workers),
                    c.timeout_ms,
                    quote(&fs::canonicalize(dir.join("input"))?),
                    if c.coverage { " --coverage" } else { "" }
                ),
            )?;
            if c.coverage {
                feedback.report(&dir, &c.workers)?;
            }
            shrink(&c, &dir, &input, &category)?;
            std::process::exit(1);
        }
        if c.coverage {
            feedback.observe(&dir, &input, index, origin)?;
        }
        if (index + 1) % 1000 == 0 {
            println!(
                "Progress: {} matches ({:.2}s)",
                index + 1,
                started.elapsed().as_secs_f64()
            );
        }
    }
    if c.coverage {
        feedback.report(&dir, &c.workers)?;
    }
    let coverage_summary = if c.coverage {
        format!("; {}", feedback.summary())
    } else {
        String::new()
    };
    let summary = format!(
        "PASS: {count} matches, 0 failures; seed={}; elapsed={:.2}s{coverage_summary}",
        c.seed,
        started.elapsed().as_secs_f64()
    );
    fs::write(dir.join("summary.txt"), format!("{summary}\n"))?;
    for name in [
        "input",
        "musl.tsv",
        "glibc.tsv",
        "musl.stderr",
        "glibc.stderr",
        "musl.status",
        "glibc.status",
    ] {
        fs::remove_file(dir.join(name))?;
    }
    println!("{summary}\nRun record: {}", dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deterministic_valid_bounded_inputs() {
        let mut a = Rng(42);
        let mut b = Rng(42);
        let mut different = Rng(43);
        let mut diverged = false;
        for i in 0..2000 {
            let x = generate(&mut a, i, 64);
            assert_eq!(x, generate(&mut b, i, 64));
            diverged |= x != generate(&mut different, i, 64);
            let offset = payload_offset(&x).unwrap();
            assert!(x.len() - offset <= 64);
        }
        assert!(diverged);
    }
    #[test]
    fn mutations_preserve_protocol_and_bounds() {
        for max_len in [0, 1, 32, 1024] {
            let mut a = Rng(42);
            let mut b = Rng(42);
            let mut input = b"10\n".to_vec();
            for _ in 0..1000 {
                let next = mutate(&mut a, &input, max_len);
                assert_eq!(next, mutate(&mut b, &input, max_len));
                let offset = payload_offset(&next).unwrap();
                assert!(next.len() - offset <= max_len);
                input = next;
            }
        }
    }
    #[test]
    fn zero_length_and_invalid_protocol() {
        assert_eq!(generate(&mut Rng(0), 1000, 0).last(), Some(&b'\n'));
        for input in [b"1\na".as_slice(), b"37\na", b"10\na\0", b"+2\na", b"\na"] {
            assert!(payload_offset(input).is_err());
        }
    }
}
