//! Coverage-guided differential campaign for one API across several workers.
use diff_fuzzing::{
    adapters::{self, PROTOCOL},
    campaign::{self, Budget, Config, Worker},
    json, sha256,
};
use std::{env, error::Error, fs, path::PathBuf, process::ExitCode};

const USAGE: &str = "fuzz-campaign --api NAME --worker ROLE=PATH... --output DIR \
[--seed N] [--cases N | --seconds S] [--batch N] [--timeout-ms N] [--max-len N] \
[--corpus DIR] [--replay FILE]... [--shrink N] | --api NAME --emit-seeds DIR [--max-len N] \
| --protocol | --list";

/// Campaign configuration, replay files and shrink attempts.
type Parsed = (Config, Vec<PathBuf>, usize);

fn parse() -> Result<Option<Parsed>, Box<dyn Error>> {
    let mut api = None;
    let mut workers = Vec::new();
    let mut output = None;
    let mut seed = 42;
    let mut budget = Budget::Cases(10_000);
    let mut batch = 256;
    let mut timeout_ms = 5_000;
    let mut max_len = 256;
    let mut corpus = None;
    let mut replay = Vec::new();
    let mut shrink = 0;
    let mut emit = None;
    let mut args = env::args().skip(1);
    while let Some(key) = args.next() {
        match key.as_str() {
            "--protocol" => {
                println!("{PROTOCOL}");
                return Ok(None);
            }
            "--list" => {
                for s in adapters::SCHEMAS {
                    println!("{}\t{}", s.api, s.name);
                }
                return Ok(None);
            }
            "--help" => {
                println!("{USAGE}");
                return Ok(None);
            }
            _ => {}
        }
        let value = args.next().ok_or(format!("Missing value for {key}"))?;
        match key.as_str() {
            "--api" => api = Some(value),
            "--worker" => {
                let (role, path) = value.split_once('=').ok_or("Expected ROLE=PATH")?;
                let path = fs::canonicalize(path)?;
                let sha256 = sha256::hex_digest(&fs::read(&path)?);
                workers.push(Worker {
                    role: role.into(),
                    path,
                    sha256,
                });
            }
            "--output" => output = Some(PathBuf::from(value)),
            "--seed" => seed = value.parse()?,
            "--cases" => budget = Budget::Cases(value.parse()?),
            "--seconds" => budget = Budget::Seconds(value.parse()?),
            "--batch" => batch = value.parse()?,
            "--timeout-ms" => timeout_ms = value.parse()?,
            "--max-len" => max_len = value.parse()?,
            "--corpus" => corpus = Some(PathBuf::from(value)),
            "--replay" => replay.push(PathBuf::from(value)),
            "--shrink" => shrink = value.parse()?,
            "--emit-seeds" => emit = Some(PathBuf::from(value)),
            _ => return Err(format!("Unknown option {key}\n{USAGE}").into()),
        }
    }
    let api = api.ok_or(USAGE)?;
    let schema = adapters::find(&api).ok_or(format!("No adapter for {api}"))?;
    if let Some(dir) = emit {
        // Encoded built-in seeds, for instrumentation checks outside the engine.
        fs::create_dir_all(&dir)?;
        for (i, values) in adapters::seeds(schema, max_len).iter().enumerate() {
            fs::write(
                dir.join(format!("seed-{i:04}.input")),
                adapters::encode(schema, values),
            )?;
        }
        return Ok(None);
    }
    let roles: std::collections::HashSet<_> = workers.iter().map(|w| &w.role).collect();
    if workers.is_empty() || roles.len() != workers.len() {
        return Err("Give each worker a distinct role".into());
    }
    let valid_budget = match budget {
        Budget::Cases(n) => n > 0,
        Budget::Seconds(s) => s > 0.0 && s.is_finite(),
    };
    if !valid_budget || batch == 0 || timeout_ms == 0 || max_len > adapters::MAX_BYTES {
        return Err("Require a positive budget, batch and timeout, and max-len <= 4096".into());
    }
    if shrink > 0 && replay.len() != 1 {
        return Err("--shrink requires exactly one --replay input".into());
    }
    let config = Config {
        api,
        seed,
        budget,
        batch,
        timeout_ms,
        max_len,
        workers,
        corpus,
        output: output.ok_or("Missing --output")?,
    };
    Ok(Some((config, replay, shrink)))
}

fn main() -> ExitCode {
    let parsed = match parse() {
        Ok(Some(parsed)) => parsed,
        Ok(None) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let (config, replay, shrink) = parsed;
    let result = if shrink > 0 {
        fs::read(&replay[0])
            .map_err(Into::into)
            .and_then(|input| campaign::shrink(&config, &input, shrink))
            .and_then(|(best, used, shape)| {
                fs::create_dir_all(&config.output)?;
                fs::write(config.output.join("minimized.input"), &best)?;
                let text = format!(
                    "{{\"attempts\":{used},\"original_bytes\":{},\"minimized_bytes\":{},\"shape\":{},\"minimized_sha256\":{}}}\n",
                    fs::metadata(&replay[0])?.len(),
                    best.len(),
                    json::string(&shape),
                    json::string(&sha256::hex_digest(&best))
                );
                fs::write(config.output.join("shrink.json"), &text)?;
                Ok(text)
            })
    } else {
        campaign::run(&config, &replay)
    };
    match result {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Campaign failed: {error}");
            ExitCode::from(2)
        }
    }
}
