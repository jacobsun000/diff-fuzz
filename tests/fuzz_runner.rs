use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

struct Temp(std::path::PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn worker(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}
fn good(value: i32, consumed: usize, range: &str) -> String {
    format!("printf 'strtol\\texternal\\t{value}\\t{consumed}\\t{range}\\n'")
}
#[test]
fn failure_detection_replay_and_shrinking() {
    let tmp = Temp(std::env::temp_dir().join(format!(
            "diff-fuzz-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
    fs::create_dir(&tmp.0).unwrap();
    let input = tmp.0.join("source");
    fs::write(&input, b"10\n12345678").unwrap();
    let cases = [
        (good(1, 0, "none"), "difference:value"),
        (good(0, 1, "none"), "difference:consumed"),
        (good(0, 0, "ERANGE"), "difference:range"),
        (good(0, 99, "none"), "glibc:protocol"),
        ("printf garbage".into(), "glibc:protocol"),
        // Use a fatal signal that never waits for a core dump handler.
        ("kill -KILL $$".into(), "glibc:crash"),
        ("exit 7".into(), "glibc:exit"),
        ("exec sleep 5".into(), "glibc:timeout"),
    ];
    for (i, (body, category)) in cases.iter().enumerate() {
        worker(&tmp.0, "musl", &good(0, 0, "none"));
        worker(&tmp.0, "glibc", body);
        let output = tmp.0.join(format!("results-{i}"));
        let run = || {
            Command::new(env!("CARGO_BIN_EXE_fuzz-strtol"))
                .args([
                    "--workers",
                    tmp.0.to_str().unwrap(),
                    "--output",
                    output.to_str().unwrap(),
                    "--replay",
                    input.to_str().unwrap(),
                    "--timeout-ms",
                    "100",
                    "--shrink",
                    "25",
                ])
                .output()
                .unwrap()
        };
        let result = run();
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(category),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let record = fs::read_dir(&output)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(
            fs::read(record.join("input")).unwrap(),
            fs::read(&input).unwrap()
        );
        for name in [
            "metadata.txt",
            "musl.tsv",
            "glibc.tsv",
            "musl.status",
            "glibc.status",
            "musl.stderr",
            "glibc.stderr",
        ] {
            assert!(record.join(name).exists());
        }
        if i == 0 {
            let minimized = record.join("minimized.input");
            assert_eq!(fs::read(&minimized).unwrap(), b"10\n");
            let replay = Command::new(env!("CARGO_BIN_EXE_fuzz-strtol"))
                .args([
                    "--workers",
                    tmp.0.to_str().unwrap(),
                    "--output",
                    output.to_str().unwrap(),
                    "--replay",
                    minimized.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(!replay.status.success());
            assert!(String::from_utf8_lossy(&replay.stderr).contains(category));
        }
        if i == 7 {
            assert!(!record.join("minimized.input").exists());
        }
    }
    worker(&tmp.0, "musl", "exit 3");
    worker(&tmp.0, "glibc", "exit 3");
    let result = Command::new(env!("CARGO_BIN_EXE_fuzz-strtol"))
        .args([
            "--workers",
            tmp.0.to_str().unwrap(),
            "--output",
            tmp.0.join("both").to_str().unwrap(),
            "--cases",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("musl:exit,glibc:exit"));
    fs::write(tmp.0.join("glibc"), "#!/missing/interpreter\n").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_fuzz-strtol"))
        .args([
            "--workers",
            tmp.0.to_str().unwrap(),
            "--output",
            tmp.0.join("environment").to_str().unwrap(),
            "--cases",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("glibc:environment"));
    worker(&tmp.0, "musl", &good(0, 0, "none"));
    worker(&tmp.0, "glibc", &good(0, 0, "none"));
    let result = Command::new(env!("CARGO_BIN_EXE_fuzz-strtol"))
        .args([
            "--workers",
            tmp.0.to_str().unwrap(),
            "--output",
            tmp.0.join("success").to_str().unwrap(),
            "--cases",
            "2",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
}

#[test]
fn coverage_feedback_namespaces_and_validation() {
    use diff_fuzzing::coverage::{Feedback, read_edges};
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("diff-coverage-test-{}-{stamp}", std::process::id());
    let tmp = Temp(std::env::temp_dir().join(name));
    fs::create_dir(&tmp.0).unwrap();
    let trace = "trace-pc-v1\n0\t401000\n401000\t401010\n";
    fs::write(tmp.0.join("musl.coverage"), trace).unwrap();
    fs::write(tmp.0.join("glibc.coverage"), trace).unwrap();
    let mut feedback = Feedback::default();
    assert!(feedback.observe(&tmp.0, b"10\n1", 0, "generated").unwrap());
    assert!(!feedback.observe(&tmp.0, b"10\n2", 1, "mutation").unwrap());
    fs::write(
        tmp.0.join("glibc.coverage"),
        format!("{trace}401010\t401020\n"),
    )
    .unwrap();
    assert!(feedback.observe(&tmp.0, b"10\n3", 2, "mutation").unwrap());
    assert_eq!(feedback.corpus.len(), 2);
    assert!(
        feedback
            .summary()
            .contains("musl_transitions=2, glibc_transitions=3")
    );
    assert_eq!(
        fs::read(tmp.0.join("corpus/case-00000002.input")).unwrap(),
        b"10\n3"
    );
    for bad in [
        "",
        "trace-pc-v1\n",
        "wrong\n0\t1\n",
        "trace-pc-v1\nx\t1\n",
        "trace-pc-v1\n0\t0\n",
        "trace-pc-v1\n0\t1\n0\t1\n",
    ] {
        fs::write(tmp.0.join("musl.coverage"), bad).unwrap();
        assert!(read_edges(&tmp.0.join("musl.coverage")).is_err());
    }
    // A stale trace must not make an uninstrumented worker appear instrumented.
    worker(&tmp.0, "musl", &good(0, 0, "none"));
    worker(&tmp.0, "glibc", &good(0, 0, "none"));
    let result = Command::new(env!("CARGO_BIN_EXE_fuzz-strtol"))
        .args([
            "--coverage",
            "--workers",
            tmp.0.to_str().unwrap(),
            "--output",
            tmp.0.join("missing").to_str().unwrap(),
            "--cases",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("musl:coverage,glibc:coverage"));
}
