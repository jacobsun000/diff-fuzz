use diff_fuzzing::read_strtol_result;
use std::{env, error::Error, path::Path};

fn compare_external(directory: &Path) -> Result<(), Box<dyn Error>> {
    let musl = read_strtol_result(&directory.join("musl.tsv"))?;
    let glibc = read_strtol_result(&directory.join("glibc.tsv"))?;
    if musl != glibc {
        return Err(format!(
            "Unexpected strtol difference (value, consumed, range error): musl={musl:?}, glibc={glibc:?}"
        )
        .into());
    }
    println!(
        "MATCH external: value={}, consumed={}, range_error={}",
        musl.0, musl.1, musl.2
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, directory] if mode == "--strtol" => compare_external(Path::new(directory)),
        _ => Err("Usage: comparator --strtol RESULTS_DIRECTORY".into()),
    }
}
