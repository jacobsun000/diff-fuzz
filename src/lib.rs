use std::{error::Error, fs, path::Path};

pub fn read_strtol_result(path: &Path) -> Result<(i64, usize, bool), Box<dyn Error>> {
    let output = fs::read_to_string(path)?;
    let fields: Vec<_> = output
        .strip_suffix('\n')
        .unwrap_or(&output)
        .split('\t')
        .collect();
    if let [
        "strtol",
        "external",
        value,
        consumed,
        range @ ("ERANGE" | "none"),
    ] = fields.as_slice()
        && let (Ok(value), Ok(consumed)) = (value.parse(), consumed.parse())
    {
        return Ok((value, consumed, *range == "ERANGE"));
    }
    Err(format!("Malformed strtol output in {}", path.display()).into())
}

pub mod adapters;
pub mod campaign;
pub mod coverage;
pub mod json;
pub mod rng;
pub mod sha256;
pub mod strtol;
