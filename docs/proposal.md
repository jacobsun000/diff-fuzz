# Incremental Differential Fuzzing for Fast Validation of Systems-Library Changes

For course CSCI5980: Safety and verification techniques for systems software

**Team Members:** Jacob Sun (<sun00572@umn.edu>), Zhengyi Lu (<lu001031@umn.edu>)

**Motivation.** The [OpenSSH/musl authentication bypass](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/), where a `crypt()` error marker was accepted as a password match, illustrates the security consequences of library–caller interactions. Maintainers reviewing frequent LLM-generated refactorings and optimizations need fast, reproducible checks for unintended behavior.

**Goal.** Build a unified differential fuzzing testing framework, focusing on interface analysis. Compare pre- and post-change versions (e.g. musl patch) and a fixed reference (e.g. glibc). Check return values, consumed-input positions, specified error behavior, and crashes using defined inputs and controlled environments. Initially start with musl and glibc comparison.

**Staged plan.**

1. **Differential execution:** Implement paired harnesses, interface-specific comparison rules, boundary inputs, and reproducible counterexamples.
2. **Coverage-guided exploration:** Use LibAFL/AFL++ to guide mutations with both programs’ coverage. Preserve historical failures and apply sanitizers where supported.
3. **Incremental testing:** Use Clang-based dependency analysis to select potentially affected APIs, replay saved inputs, and focus each commit’s fuzzing budget. Reuse analysis and reference results with explicit cache invalidation; broaden testing when dependencies are uncertain.
4. **Stretch goal:** Evaluate LLM suggestions for additional targets and boundary inputs without allowing them to exclude statically selected tests.

**Evaluation.** Compare against full-interface differential fuzzing with the same starting corpus and time budget. Use historical changes and separately reported injected defects. Measure total checking time, detected regressions, missed known defects, and false alarms. Deliver a working prototype and an evaluation of its speed–detection tradeoff; finite testing will not establish universal equivalence.
