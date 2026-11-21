use std::{error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let musl = fs::read_to_string("build/results/musl.tsv")?;
    let glibc = fs::read_to_string("build/results/glibc.tsv")?;
    let left: Vec<_> = musl.lines().collect();
    let right: Vec<_> = glibc.lines().collect();
    if left.len() != 18 || right.len() != 18 {
        return Err("Expected six strtol and twelve crypt cases per worker".into());
    }
    let mut differences = 0;
    for (index, (a, b)) in left.iter().zip(&right).enumerate() {
        let a: Vec<_> = a.split('\t').collect();
        let b: Vec<_> = b.split('\t').collect();
        if a.len() != 5 || b.len() != 5 || a[..2] != b[..2] {
            return Err("Malformed or misaligned worker results".into());
        }
        if index < 6 {
            if a[0] != "strtol" || a != b {
                return Err(format!("Unexpected strtol difference: {}", a[1]).into());
            }
            println!(
                "MATCH {}: value={}, consumed={}, errno={}",
                a[1], a[2], a[3], a[4]
            );
            continue;
        }
        let case = index - 6;
        let length = [0, 1, 255, 256, 257, 1024][case % 6];
        let prefix = if case < 6 { "$5$" } else { "$6$" };
        if a[0] != "crypt" || !b[2].starts_with(prefix) || b[4] != "0" {
            return Err(format!("Unexpected glibc crypt result: {}", b[1]).into());
        }
        // Successful crypt calls do not promise a particular errno value.
        if length <= 256 {
            if a[2] != b[2] || a[4] != "0" {
                return Err(format!("Unexpected crypt difference: {}", a[1]).into());
            }
            println!("MATCH {}: identical hashes", a[1]);
        } else {
            if a[2] != "*" || a[4] != "1" {
                return Err(format!("Expected pinned musl error marker: {}", a[1]).into());
            }
            differences += 1;
            println!(
                "EXPECTED DIFFERENCE {}: musl=*, glibc=hash; unsafe '*' comparison: musl=true, glibc=false",
                a[1]
            );
        }
    }
    if differences != 4 {
        return Err("Expected four long-password differences".into());
    }
    println!("PASS: 18 cases, 14 matches, 4 expected differences; raw results in build/results/");
    Ok(())
}
