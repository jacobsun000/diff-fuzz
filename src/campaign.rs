//! Per-API coverage-guided campaign over several isolated library workers.
//!
//! Every input runs on each worker (for example musl before, musl after and
//! glibc). Feedback keeps one transition set per worker namespace and retains
//! an input when any worker gains a transition. Raw outputs are recorded; the
//! Python scheduler applies the semantic comparison rules.
use crate::{
    adapters::{self, PROTOCOL, Schema, Value},
    json,
    rng::Rng,
    sha256,
};
use std::{
    collections::{BTreeMap, HashSet},
    error::Error,
    fs::{self, File},
    io::{BufWriter, Write},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;
pub type Edge = (u64, u64);

#[derive(Clone, Debug)]
pub struct Worker {
    pub role: String,
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Clone, Copy, Debug)]
pub enum Budget {
    Cases(usize),
    Seconds(f64),
}

pub struct Config {
    pub api: String,
    pub seed: u64,
    pub budget: Budget,
    pub batch: usize,
    pub timeout_ms: u64,
    pub max_len: usize,
    pub workers: Vec<Worker>,
    pub corpus: Option<PathBuf>,
    pub output: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    /// The worker refused an input that the engine validated.
    Invalid(String),
    Timeout,
    Crash(i32),
    Exit(i32),
    Malformed(String),
    Spawn(String),
    /// No transition was recorded: the observed copy is not instrumented.
    Coverage,
}

impl Status {
    pub fn tag(&self) -> String {
        match self {
            Status::Ok => "ok".into(),
            Status::Invalid(_) => "invalid".into(),
            Status::Timeout => "timeout".into(),
            Status::Crash(s) => format!("crash:{s}"),
            Status::Exit(c) => format!("exit:{c}"),
            Status::Malformed(_) => "malformed".into(),
            Status::Spawn(_) => "spawn".into(),
            Status::Coverage => "coverage".into(),
        }
    }
    fn detail(&self) -> String {
        match self {
            Status::Invalid(s) | Status::Malformed(s) | Status::Spawn(s) => s.clone(),
            _ => String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Side {
    pub status: Status,
    pub native: String,
    pub observed: String,
    pub edges: Vec<Edge>,
}

impl Side {
    fn failed(status: Status) -> Side {
        Side {
            status,
            native: String::new(),
            observed: String::new(),
            edges: Vec::new(),
        }
    }
}

/// Stable per-API stream seed, independent of scheduling and job order.
pub fn stream_seed(seed: u64, api: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in api.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    Rng(seed ^ h).next_u64()
}

fn frame(inputs: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for input in inputs {
        out.extend((input.len() as u32).to_le_bytes());
        out.extend(*input);
    }
    out
}

#[repr(C)]
struct RLimit {
    cur: u64,
    max: u64,
}
unsafe extern "C" {
    fn setrlimit(resource: i32, limit: *const RLimit) -> i32;
}
const RLIMIT_CPU: i32 = 0;
const RLIMIT_CORE: i32 = 4;
const RLIMIT_AS: i32 = 9;

/// Spawn one worker on a framed batch with identical environment and limits.
fn spawn(
    worker: &Worker,
    api: &str,
    data: &[u8],
    dir: &Path,
    timeout: Duration,
) -> Result<std::result::Result<(std::process::ExitStatus, bool, String), String>> {
    let input = dir.join(format!("{}.in", worker.role));
    let output = dir.join(format!("{}.out", worker.role));
    fs::write(&input, data)?;
    let cpu = timeout.as_secs() + 2;
    let mut command = Command::new(&worker.path);
    command
        .arg(api)
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .current_dir(dir)
        .stdin(Stdio::from(File::open(&input)?))
        .stdout(Stdio::from(File::create(&output)?))
        .stderr(Stdio::from(File::create(
            dir.join(format!("{}.err", worker.role)),
        )?));
    // SAFETY: setrlimit is async-signal-safe and the closure allocates nothing.
    unsafe {
        command.pre_exec(move || {
            for (resource, value) in [(RLIMIT_CORE, 0), (RLIMIT_CPU, cpu), (RLIMIT_AS, 1u64 << 31)]
            {
                let limit = RLimit {
                    cur: value,
                    max: value,
                };
                if setrlimit(resource, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return Ok(Err(error.to_string())),
    };
    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() >= timeout {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            timed_out = true;
            let _ = child.kill();
            break child.wait()?;
        }
        std::thread::sleep(Duration::from_micros(200));
    };
    let text = String::from_utf8_lossy(&fs::read(&output)?).into_owned();
    Ok(Ok((status, timed_out, text)))
}

fn parse_line(schema: &Schema, values: &[Value], line: &str) -> Side {
    let fields: Vec<_> = line.split('\t').collect();
    match fields.as_slice() {
        ["I", reason] => Side::failed(Status::Invalid((*reason).into())),
        ["R", native, observed, count, edges] => {
            for out in [native, observed] {
                if let Err(e) = adapters::check_output(schema, values, out) {
                    return Side::failed(Status::Malformed(e));
                }
            }
            let mut parsed = Vec::new();
            for pair in edges.split(' ').filter(|p| !p.is_empty()) {
                let Some((a, b)) = pair.split_once(':') else {
                    return Side::failed(Status::Malformed("bad edge".into()));
                };
                match (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) {
                    (Ok(a), Ok(b)) if b != 0 => parsed.push((a, b)),
                    _ => return Side::failed(Status::Malformed("bad edge".into())),
                }
            }
            if count.parse::<usize>().ok() != Some(parsed.len()) {
                return Side::failed(Status::Malformed("edge count".into()));
            }
            if parsed.is_empty() {
                return Side::failed(Status::Coverage);
            }
            Side {
                status: Status::Ok,
                native: (*native).into(),
                observed: (*observed).into(),
                edges: parsed,
            }
        }
        _ => Side::failed(Status::Malformed(format!(
            "unexpected line {:?}",
            line.chars().take(80).collect::<String>()
        ))),
    }
}

/// Run inputs on one worker. A failed batch is rerun one input at a time so
/// crashes, timeouts and malformed responses are attributed to single inputs.
pub fn run_worker(
    worker: &Worker,
    schema: &Schema,
    inputs: &[(&[u8], &[Value])],
    dir: &Path,
    timeout_ms: u64,
) -> Result<Vec<Side>> {
    let data = frame(&inputs.iter().map(|(b, _)| *b).collect::<Vec<_>>());
    let timeout = Duration::from_millis(timeout_ms);
    if let Ok((status, false, text)) = spawn(worker, schema.api, &data, dir, timeout)?
        && status.success()
    {
        let lines: Vec<_> = text.lines().collect();
        if lines.len() == inputs.len() {
            return Ok(lines
                .iter()
                .zip(inputs)
                .map(|(line, (_, values))| parse_line(schema, values, line))
                .collect());
        }
    }
    let mut sides = Vec::new();
    for (bytes, values) in inputs {
        let side = match spawn(worker, schema.api, &frame(&[bytes]), dir, timeout)? {
            Err(error) => Side::failed(Status::Spawn(error)),
            Ok((_, true, _)) => Side::failed(Status::Timeout),
            Ok((status, false, text)) => {
                if let Some(signal) = status.signal() {
                    Side::failed(Status::Crash(signal))
                } else if !status.success() {
                    Side::failed(Status::Exit(status.code().unwrap_or(-1)))
                } else {
                    let lines: Vec<_> = text.lines().collect();
                    if lines.len() == 1 {
                        parse_line(schema, values, lines[0])
                    } else {
                        Side::failed(Status::Malformed(format!("{} lines", lines.len())))
                    }
                }
            }
        };
        sides.push(side);
    }
    Ok(sides)
}

/// Check that every worker speaks the protocol and offers the adapter.
pub fn handshake(workers: &[Worker], api: &str) -> Result<()> {
    for w in workers {
        let protocol = Command::new(&w.path)
            .arg("--protocol")
            .env_clear()
            .output()?;
        if String::from_utf8_lossy(&protocol.stdout).trim() != PROTOCOL {
            return Err(format!("{}: worker does not speak {PROTOCOL}", w.role).into());
        }
        let list = Command::new(&w.path)
            .arg("--adapters")
            .env_clear()
            .output()?;
        if !String::from_utf8_lossy(&list.stdout)
            .lines()
            .any(|l| l == api)
        {
            return Err(format!("{}: adapter unavailable for {api}", w.role).into());
        }
    }
    Ok(())
}

pub struct Outcome {
    pub sides: Vec<Side>,
}

impl Outcome {
    /// Full raw signature for the ordered outcome digest.
    pub fn raw(&self) -> String {
        self.sides
            .iter()
            .map(|s| format!("{}|{}|{}", s.status.tag(), s.native, s.observed))
            .collect::<Vec<_>>()
            .join(";")
    }
    /// Outcome class preserved by shrinking: statuses, normalized equality
    /// between every pair of workers and native/observed agreement.
    pub fn shape(&self, schema: &Schema) -> String {
        let norm: Vec<_> = self
            .sides
            .iter()
            .map(|s| adapters::normalize(schema, &s.native))
            .collect();
        let mut parts: Vec<String> = self.sides.iter().map(|s| s.status.tag()).collect();
        for i in 0..norm.len() {
            for j in i + 1..norm.len() {
                parts.push(format!("{i}{j}={}", norm[i] == norm[j]));
            }
        }
        for s in &self.sides {
            parts.push(format!(
                "same={}",
                adapters::normalize(schema, &s.native) == adapters::normalize(schema, &s.observed)
            ));
        }
        parts.join(",")
    }
    pub fn interesting(&self) -> bool {
        self.sides
            .iter()
            .any(|s| s.status != Status::Ok || s.native != s.observed)
            || self.sides.windows(2).any(|w| w[0].native != w[1].native)
    }
}

#[allow(clippy::too_many_arguments)]
fn record(
    index: usize,
    origin: &str,
    bytes: &[u8],
    schema: &Schema,
    values: &[Value],
    workers: &[Worker],
    outcome: &Outcome,
    new: &[usize],
) -> String {
    let sides: Vec<String> = workers
        .iter()
        .zip(&outcome.sides)
        .zip(new)
        .map(|((w, s), n)| {
            format!(
                "{}:{{\"status\":{},\"detail\":{},\"native\":{},\"observed\":{},\"edges\":{},\"new\":{}}}",
                json::string(&w.role),
                json::string(&s.status.tag()),
                json::string(&s.status.detail()),
                json::string(&s.native),
                json::string(&s.observed),
                s.edges.len(),
                n
            )
        })
        .collect();
    format!(
        "{{\"index\":{index},\"origin\":{},\"sha256\":{},\"input\":{},\"render\":{},\"sides\":{{{}}}}}",
        json::string(origin),
        json::string(&sha256::hex_digest(bytes)),
        json::string(&sha256::hex(bytes)),
        json::string(&adapters::render(schema, values)),
        sides.join(",")
    )
}

/// Load a frozen corpus. Files are read, never written. Inputs that do not
/// decode under this schema are skipped and counted.
type Inputs = Vec<(String, Vec<u8>)>;

fn load_corpus(schema: &Schema, dir: &Path) -> Result<(Inputs, usize)> {
    let mut files: Vec<_> = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<_>>()?;
    files.sort();
    let mut out = Vec::new();
    let mut skipped = 0;
    for path in files {
        if path.extension().is_some_and(|e| e == "input") {
            let bytes = fs::read(&path)?;
            if adapters::decode(schema, &bytes).is_ok() {
                out.push((path.display().to_string(), bytes));
            } else {
                skipped += 1;
            }
        }
    }
    Ok((out, skipped))
}

pub struct Feedback {
    seen: Vec<HashSet<Edge>>,
}

impl Feedback {
    pub fn new(n: usize) -> Feedback {
        Feedback {
            seen: vec![HashSet::new(); n],
        }
    }
    /// New transitions per namespace. Failed sides contribute nothing.
    pub fn observe(&mut self, outcome: &Outcome) -> Vec<usize> {
        self.seen
            .iter_mut()
            .zip(&outcome.sides)
            .map(|(seen, side)| side.edges.iter().filter(|e| seen.insert(**e)).count())
            .collect()
    }
    pub fn totals(&self) -> Vec<usize> {
        self.seen.iter().map(HashSet::len).collect()
    }
}

pub fn execute(
    config: &Config,
    schema: &Schema,
    batch: &[(Vec<u8>, Vec<Value>)],
    scratch: &Path,
) -> Result<Vec<Outcome>> {
    let refs: Vec<(&[u8], &[Value])> = batch
        .iter()
        .map(|(b, v)| (b.as_slice(), v.as_slice()))
        .collect();
    let mut per_worker = Vec::new();
    for worker in &config.workers {
        per_worker.push(run_worker(
            worker,
            schema,
            &refs,
            scratch,
            config.timeout_ms,
        )?);
    }
    Ok((0..batch.len())
        .map(|i| Outcome {
            sides: per_worker.iter().map(|w| w[i].clone()).collect(),
        })
        .collect())
}

struct Chain([u8; 32]);
impl Chain {
    fn push(&mut self, parts: &[&[u8]]) {
        let mut data = self.0.to_vec();
        for p in parts {
            data.extend((p.len() as u64).to_le_bytes());
            data.extend(*p);
        }
        self.0 = sha256::digest(&data);
    }
}

/// Run a fixed-count or fixed-time campaign, or replay explicit inputs.
pub fn run(config: &Config, replay: &[PathBuf]) -> Result<String> {
    let schema = adapters::find(&config.api).ok_or("no adapter for this API")?;
    handshake(&config.workers, &config.api)?;
    fs::create_dir_all(&config.output)?;
    let scratch = config.output.join("scratch");
    fs::create_dir_all(&scratch)?;
    let corpus_out = config.output.join("corpus");
    fs::create_dir_all(&corpus_out)?;
    let stream = stream_seed(config.seed, &config.api);
    let mut rng = Rng(stream);

    let mut pending: Vec<(String, Vec<u8>)> = Vec::new();
    let mut frozen_files = 0;
    let mut frozen_skipped = 0;
    let mut frozen_digest = Chain([0; 32]);
    if !replay.is_empty() {
        for path in replay {
            let bytes = fs::read(path)?;
            adapters::decode(schema, &bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            pending.push(("replay".into(), bytes));
        }
    } else {
        if let Some(dir) = &config.corpus
            && dir.is_dir()
        {
            let (files, skipped) = load_corpus(schema, dir)?;
            frozen_files = files.len();
            frozen_skipped = skipped;
            for (_, bytes) in &files {
                frozen_digest.push(&[bytes]);
            }
            pending.extend(files.into_iter().map(|(_, b)| ("corpus".to_string(), b)));
        }
        for values in adapters::seeds(schema, config.max_len) {
            pending.push(("seed".into(), adapters::encode(schema, &values)));
        }
    }
    let mut seen_inputs: HashSet<[u8; 32]> = HashSet::new();
    pending.retain(|(_, b)| seen_inputs.insert(sha256::digest(b)));
    pending.reverse();

    let mut feedback = Feedback::new(config.workers.len());
    let mut corpus: Vec<Vec<Value>> = Vec::new();
    let mut records = BufWriter::new(File::create(config.output.join("records.jsonl"))?);
    let mut curve = BufWriter::new(File::create(config.output.join("coverage.tsv"))?);
    let roles: Vec<_> = config.workers.iter().map(|w| w.role.as_str()).collect();
    writeln!(
        curve,
        "index\torigin\t{}\t{}\tcorpus",
        roles
            .iter()
            .map(|r| format!("{r}_new"))
            .collect::<Vec<_>>()
            .join("\t"),
        roles
            .iter()
            .map(|r| format!("{r}_total"))
            .collect::<Vec<_>>()
            .join("\t"),
    )?;
    let mut input_chain = Chain([0; 32]);
    let mut outcome_chain = Chain([0; 32]);
    let mut origins: BTreeMap<String, usize> = BTreeMap::new();
    let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
    let mut candidates = 0usize;
    let mut executed = 0usize;
    let started = Instant::now();
    let limit = match config.budget {
        Budget::Cases(n) if replay.is_empty() => n,
        _ => usize::MAX,
    };
    loop {
        let elapsed = started.elapsed().as_secs_f64();
        if executed >= limit
            || (!replay.is_empty() && pending.is_empty())
            || matches!(config.budget, Budget::Seconds(s) if replay.is_empty() && elapsed >= s)
        {
            break;
        }
        let size = config.batch.min(limit - executed);
        let mut batch: Vec<(String, Vec<u8>, Vec<Value>)> = Vec::new();
        while batch.len() < size {
            let (origin, values) = if let Some((origin, bytes)) = pending.pop() {
                (origin, adapters::decode(schema, &bytes)?)
            } else if !replay.is_empty() {
                break;
            } else if !corpus.is_empty() && rng.pick(10) != 0 {
                let parent = rng.pick(corpus.len());
                let donor = rng.pick(corpus.len());
                (
                    "mutation".into(),
                    adapters::mutate(
                        schema,
                        &mut rng,
                        &corpus[parent],
                        Some(&corpus[donor]),
                        config.max_len,
                    ),
                )
            } else {
                (
                    "generated".into(),
                    adapters::generate(schema, &mut rng, config.max_len),
                )
            };
            let bytes = adapters::encode(schema, &values);
            batch.push((origin, bytes, values));
        }
        if batch.is_empty() {
            break;
        }
        let pairs: Vec<_> = batch
            .iter()
            .map(|(_, b, v)| (b.clone(), v.clone()))
            .collect();
        let outcomes = execute(config, schema, &pairs, &scratch)?;
        for ((origin, bytes, values), outcome) in batch.into_iter().zip(outcomes) {
            let index = executed;
            executed += 1;
            *origins.entry(origin.clone()).or_default() += 1;
            for (w, s) in config.workers.iter().zip(&outcome.sides) {
                *statuses
                    .entry(format!("{}:{}", w.role, s.status.tag()))
                    .or_default() += 1;
            }
            let digest = sha256::digest(&bytes);
            input_chain.push(&[&digest]);
            outcome_chain.push(&[&digest, outcome.raw().as_bytes()]);
            let new = feedback.observe(&outcome);
            let gained = new.iter().any(|n| *n > 0);
            if gained {
                corpus.push(values.clone());
                fs::write(
                    corpus_out.join(format!("{}.input", sha256::hex(&digest))),
                    &bytes,
                )?;
                let totals = feedback.totals();
                writeln!(
                    curve,
                    "{index}\t{origin}\t{}\t{}\t{}",
                    new.iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join("\t"),
                    totals
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join("\t"),
                    corpus.len()
                )?;
            }
            if !replay.is_empty() || outcome.interesting() {
                candidates += usize::from(outcome.interesting());
                writeln!(
                    records,
                    "{}",
                    record(
                        index,
                        &origin,
                        &bytes,
                        schema,
                        &values,
                        &config.workers,
                        &outcome,
                        &new
                    )
                )?;
            }
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    records.flush()?;
    curve.flush()?;
    fs::remove_dir_all(&scratch)?;
    let totals = feedback.totals();
    let namespaces: Vec<String> = config
        .workers
        .iter()
        .zip(&totals)
        .map(|(w, t)| {
            format!(
                "{}:{{\"namespace\":{},\"worker_sha256\":{},\"transitions\":{t}}}",
                json::string(&w.role),
                json::string(&format!("{}/{}/{}", config.api, w.role, w.sha256)),
                json::string(&w.sha256)
            )
        })
        .collect();
    let (budget_kind, budget_value) = match config.budget {
        Budget::Cases(n) => ("cases", n as f64),
        Budget::Seconds(s) => ("seconds", s),
    };
    let overshoot = match config.budget {
        Budget::Seconds(s) if replay.is_empty() => (elapsed - s).max(0.0),
        _ => 0.0,
    };
    let map = |m: &BTreeMap<String, usize>| {
        m.iter()
            .map(|(k, v)| format!("{}:{v}", json::string(k)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let summary = format!(
        "{{\"protocol\":{},\"api\":{},\"schema\":{},\"mode\":{},\"seed\":{},\"stream_seed\":{stream},\"budget\":{{\"kind\":{},\"value\":{budget_value}}},\"batch\":{},\"timeout_ms\":{},\"max_len\":{},\"executed\":{executed},\"elapsed_seconds\":{elapsed},\"overshoot_seconds\":{overshoot},\"origins\":{{{}}},\"statuses\":{{{}}},\"candidates\":{candidates},\"retained\":{},\"frozen\":{{\"files\":{frozen_files},\"skipped_incompatible\":{frozen_skipped},\"digest\":{}}},\"input_chain\":{},\"outcome_chain\":{},\"workers\":{{{}}}}}\n",
        json::string(PROTOCOL),
        json::string(&config.api),
        json::string(schema.name),
        json::string(if replay.is_empty() {
            "campaign"
        } else {
            "replay"
        }),
        config.seed,
        json::string(budget_kind),
        config.batch,
        config.timeout_ms,
        config.max_len,
        map(&origins),
        map(&statuses),
        corpus.len(),
        json::string(&sha256::hex(&frozen_digest.0)),
        json::string(&sha256::hex(&input_chain.0)),
        json::string(&sha256::hex(&outcome_chain.0)),
        namespaces.join(",")
    );
    fs::write(config.output.join("summary.json"), &summary)?;
    Ok(summary)
}

/// Shrink one input while its outcome shape stays the same. Returns the
/// minimized bytes and the number of executions used.
pub fn shrink(config: &Config, input: &[u8], attempts: usize) -> Result<(Vec<u8>, usize, String)> {
    let schema = adapters::find(&config.api).ok_or("no adapter for this API")?;
    handshake(&config.workers, &config.api)?;
    let scratch = config.output.join("shrink-scratch");
    fs::create_dir_all(&scratch)?;
    let mut best = adapters::decode(schema, input)?;
    let shape_of = |values: &[Value]| -> Result<String> {
        let bytes = adapters::encode(schema, values);
        let outcome = execute(config, schema, &[(bytes, values.to_vec())], &scratch)?.remove(0);
        Ok(outcome.shape(schema))
    };
    let target = shape_of(&best)?;
    let mut used = 1;
    let try_candidate =
        |best: &mut Vec<Value>, candidate: Vec<Value>, used: &mut usize| -> Result<bool> {
            if *used >= attempts
                || adapters::validate(schema, &candidate).is_err()
                || candidate == *best
            {
                return Ok(false);
            }
            *used += 1;
            if shape_of(&candidate)? == target {
                *best = candidate;
                return Ok(true);
            }
            Ok(false)
        };
    // Delete chunks from each buffer, halving the chunk size.
    for field in 0..best.len() {
        let len = match &best[field] {
            Value::Bytes(b) => b.len(),
            Value::Wide(w) => w.len(),
            _ => continue,
        };
        let mut chunk = len.max(1);
        while chunk > 0 {
            let mut pos = 0;
            loop {
                let current = match &best[field] {
                    Value::Bytes(b) => b.len(),
                    Value::Wide(w) => w.len(),
                    _ => 0,
                };
                if pos >= current {
                    break;
                }
                let mut candidate = best.clone();
                let end = (pos + chunk).min(current);
                match &mut candidate[field] {
                    Value::Bytes(b) => drop(b.drain(pos..end)),
                    Value::Wide(w) => drop(w.drain(pos..end)),
                    _ => {}
                }
                let mut fitted = candidate.clone();
                adapters::fit(schema, &mut fitted, adapters::MAX_BYTES);
                if !try_candidate(&mut best, fitted, &mut used)? {
                    pos += chunk;
                }
            }
            chunk /= 2;
        }
    }
    // Simplify elements and sizes toward small canonical values.
    for field in 0..best.len() {
        let n = match &best[field] {
            Value::Bytes(b) => b.len(),
            Value::Wide(w) => w.len(),
            Value::Num(_) | Value::Char(_) => 1,
        };
        for pos in 0..n {
            let options: Vec<Value> = match &best[field] {
                Value::Bytes(b) => b"a0 "
                    .iter()
                    .filter(|x| **x < b[pos])
                    .map(|x| {
                        let mut c = b.clone();
                        c[pos] = *x;
                        Value::Bytes(c)
                    })
                    .collect(),
                Value::Wide(w) => [1, 'a' as i32]
                    .iter()
                    .filter(|x| (**x as i64).abs() < (w[pos] as i64).abs())
                    .map(|x| {
                        let mut c = w.clone();
                        c[pos] = *x;
                        Value::Wide(c)
                    })
                    .collect(),
                Value::Num(v) => [0, 1, 2]
                    .iter()
                    .filter(|x| **x < *v)
                    .map(|x| Value::Num(*x))
                    .collect(),
                Value::Char(v) => [0, 'a' as i32]
                    .iter()
                    .filter(|x| x.unsigned_abs() < v.unsigned_abs())
                    .map(|x| Value::Char(*x))
                    .collect(),
            };
            for option in options {
                let mut candidate = best.clone();
                candidate[field] = option;
                if try_candidate(&mut best, candidate, &mut used)? {
                    break;
                }
            }
        }
    }
    fs::remove_dir_all(&scratch)?;
    Ok((adapters::encode(schema, &best), used, target))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strlen(text: &[u8]) -> (&'static Schema, Vec<Value>) {
        let schema = adapters::find("strlen").unwrap();
        let mut data = (text.len() as u32).to_le_bytes().to_vec();
        data.extend_from_slice(text);
        (schema, adapters::decode(schema, &data).unwrap())
    }

    #[test]
    fn worker_lines_are_validated() {
        let (schema, values) = strlen(b"abc");
        let ok = parse_line(schema, &values, "R\t3\t3\t2\t1:2 2:3");
        assert_eq!(ok.status.tag(), "ok");
        assert_eq!(ok.edges, vec![(1, 2), (2, 3)]);
        for (line, tag) in [
            ("I\tembedded NUL", "invalid"),
            ("R\t4\t4\t1\t1:2", "malformed"),
            ("R\t3\t3\t2\t1:2", "malformed"),
            ("R\t3\t3\t1\t1:0", "malformed"),
            ("R\t3\t3\t1\tzz", "malformed"),
            ("R\t3\t3\t0\t", "coverage"),
            ("garbage", "malformed"),
        ] {
            assert_eq!(
                parse_line(schema, &values, line).status.tag(),
                tag,
                "{line}"
            );
        }
    }

    #[test]
    fn streams_depend_on_seed_and_api_only() {
        assert_eq!(stream_seed(42, "strlen"), stream_seed(42, "strlen"));
        assert_ne!(stream_seed(42, "strlen"), stream_seed(43, "strlen"));
        assert_ne!(stream_seed(42, "strlen"), stream_seed(42, "strnlen"));
    }
}
