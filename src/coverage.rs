//! Separate exact PC-transition sets for each instrumented library binary.
use std::{
    collections::BTreeSet,
    error::Error,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    process::Command,
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
type Edge = (u64, u64);
pub fn read_edges(path: &Path) -> Result<BTreeSet<Edge>> {
    let text = fs::read_to_string(path)?;
    let mut lines = text.lines();
    if lines.next() != Some("trace-pc-v1") {
        return Err("Invalid coverage header".into());
    }
    let mut edges = BTreeSet::new();
    for line in lines {
        let (from, to) = line.split_once('\t').ok_or("Invalid coverage edge")?;
        let edge = (u64::from_str_radix(from, 16)?, u64::from_str_radix(to, 16)?);
        if edge.1 == 0 || !edges.insert(edge) {
            return Err("Invalid or duplicate coverage edge".into());
        }
    }
    if edges.is_empty() || edges.len() > 4096 {
        return Err("Empty or oversized coverage trace".into());
    }
    Ok(edges)
}
#[derive(Default)]
pub struct Feedback {
    seen: [BTreeSet<Edge>; 2],
    pub corpus: Vec<Vec<u8>>,
}
impl Feedback {
    pub fn observe(
        &mut self,
        dir: &Path,
        input: &[u8],
        index: usize,
        origin: &str,
    ) -> Result<bool> {
        let traces = [
            read_edges(&dir.join("musl.coverage"))?,
            read_edges(&dir.join("glibc.coverage"))?,
        ];
        let new = [
            traces[0].difference(&self.seen[0]).count(),
            traces[1].difference(&self.seen[1]).count(),
        ];
        for (seen, trace) in self.seen.iter_mut().zip(&traces) {
            seen.extend(trace);
        }
        if new.iter().any(|n| *n > 0) {
            let name = format!("case-{index:08}");
            let corpus = dir.join("corpus");
            fs::create_dir_all(&corpus)?;
            fs::write(corpus.join(format!("{name}.input")), input)?;
            for lib in ["musl", "glibc"] {
                fs::copy(
                    dir.join(format!("{lib}.coverage")),
                    corpus.join(format!("{name}.{lib}.coverage")),
                )?;
            }
            self.corpus.push(input.to_vec());
        }
        let curve = dir.join("coverage.tsv");
        let exists = curve.exists();
        let mut file = OpenOptions::new().create(true).append(true).open(curve)?;
        if !exists {
            writeln!(
                file,
                "case\torigin\tmusl_new\tglibc_new\tmusl_total\tglibc_total\tcorpus"
            )?;
        }
        writeln!(
            file,
            "{index}\t{origin}\t{}\t{}\t{}\t{}\t{}",
            new[0],
            new[1],
            self.seen[0].len(),
            self.seen[1].len(),
            self.corpus.len()
        )?;
        Ok(new.iter().any(|n| *n > 0))
    }
    pub fn summary(&self) -> String {
        format!(
            "musl_transitions={}, glibc_transitions={}, corpus={}",
            self.seen[0].len(),
            self.seen[1].len(),
            self.corpus.len()
        )
    }
    pub fn report(&self, dir: &Path, workers: &Path) -> Result<()> {
        for (lib, seen) in ["musl", "glibc"].iter().zip(&self.seen) {
            let mut edges = String::from("trace-pc-v1\n");
            for (from, to) in seen {
                edges.push_str(&format!("{from:x}\t{to:x}\n"));
            }
            fs::write(dir.join(format!("{lib}.edges")), edges)?;
            let pcs: BTreeSet<_> = seen
                .iter()
                .flat_map(|(a, b)| [*a, *b])
                .filter(|pc| *pc != 0)
                .collect();
            let mut report = String::new();
            for pc in pcs {
                let output = Command::new("addr2line")
                    .args(["-f", "-e"])
                    .arg(workers.join(lib))
                    .arg(format!("{:x}", pc - 1))
                    .output()?;
                if !output.status.success() {
                    return Err("addr2line failed".into());
                }
                report.push_str(&format!(
                    "{pc:x}\n{}",
                    String::from_utf8_lossy(&output.stdout)
                ));
            }
            fs::write(dir.join(format!("{lib}.sources.txt")), report)?;
        }
        Ok(())
    }
}
