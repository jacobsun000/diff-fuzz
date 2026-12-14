# Differential fuzzing of byte arithmetic

Use Python 3.10+ and Clang with UBSan and SanitizerCoverage on Linux x86-64.
Run from the repository root.

```sh
python3 -B experiments/byte_ops/test_evaluate.py
python3 -B experiments/byte_ops/evaluate.py --cases 10000 --seed 42 --jobs 3 --fresh
python3 -B experiments/byte_ops/evaluate.py --seconds 1 --function score --function bucket --jobs 2
```

Each input is one unsigned byte. Each worker calls the original, changed
and reference functions on that byte. A broken baseline aborts the run.
The three changes exercise equivalent parity logic, a shared bound affecting
score and bucket, and a parity regression at 10.

Full testing runs every requested function. Incremental testing intersects
that list with callers affected by the source change. Each function has its
own generator, seed (base plus API index), history and corpus per change.
The generator flips bits, adds small offsets or draws fresh bytes. It retains
inputs that reach new Clang trace-pc-guard points in any version. This small
custom loop replaces AFL++ so the two policies can run separate C processes
concurrently on identical batches and cross-check their feedback.

Choose either an exact input count including seeds or a wall time per
function per change (default one second). Time includes mutation and paired
execution, excludes compilation and final replay, and can overshoot by one
batch of up to 1,024 inputs. Jobs limit concurrent function campaigns.
Shared elapsed times cannot measure independent policy speedups. For
repeatable streams use a count, the same toolchain and seed, and `--fresh`.
Otherwise saved failing bytes run first and caches persist across runs.

The printed run directory under `build/byte-ops/` contains metadata and
`results.json`. Each change records the initial seeds and the exact byte
stream per function. Each policy stores summaries and distinct failures,
with per-function corpus files and input hashes. Mismatch counts include
repeated bytes. Replaying distinct bytes to record all three outputs does
not consume the fuzzing budget. For example, with RUN set to the run path,
replay the parity discrepancy using the mask 4 (1 for score, 2 for bucket).

```sh
printf '\012' | "$RUN/local/compare" 4 2  # original and changed
printf '\012' | "$RUN/local/compare" 4 1  # reference
```

The fixture has only 256 possible inputs and a 63-point coverage limit.
Results apply to these arithmetic examples only.
