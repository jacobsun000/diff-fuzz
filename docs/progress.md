# Progress Report: Incremental Differential Fuzzing

For course CSCI5980: Safety and verification techniques for systems software

**Team Members:** Jacob Sun (<sun00572@umn.edu>), Zhengyi Lu (<lu001031@umn.edu>)

**Current status.** We have completed the first working baseline for differential execution. Both musl and glibc build successfully, and we can run some hard-coded tests against each library and compare their results. This establishes the starting point for the fuzzing and incremental testing stages in the proposal.

**Library setup.** We cloned musl 1.2.5 and glibc 2.38. musl 1.2.5 contains the `crypt()` behavior discussed in the OpenSSH example. We chose glibc 2.38 because it includes its own password-hashing library. Both libraries are built locally, and each C test program is statically linked to its corresponding library. We built a Rust program (Which will later be the incremental differential fuzzing framework) compares the outputs. **Details in this [Repository](https://www.github.com/jacobsun000/diff-fuzz)**.

**Initial tests and results.** We ran 18 test cases across two interfaces:

- **`strtol`:** Six cases cover decimal, hexadecimal, octal, whitespace and signs, trailing characters, and positive and negative overflow. We check the returned number, how much input was consumed, and range errors. All six cases agree between the libraries.
- **`crypt`:** Twelve cases cover SHA-256 and SHA-512 with password lengths of 0, 1, 255, 256, 257, and 1024 bytes. The eight cases with lengths up to 256 bytes produce matching hashes. In the four longer-password cases, musl returns `*`, while glibc returns a hash.

The result is **14 matches and 4 expected differences**. A small local caller model also shows how comparing musl's error marker directly with a stored `*` field can accept an error as a password match. This captures the library–caller interaction motivating the project without running an SSH server. In these cases, musl leaves `errno` at zero, showing why the return value itself matters.

**Reproducibility.** Raw outputs are saved for inspection and replay. The scripts use a fixed locale and a timeout, and we verified that each test program uses the intended library. We also checked that the comparator rejects an intentionally changed result. The comparison can be rerun with `bash scripts/compare.sh`.

**Next steps.** The current prototype uses fixed inputs; coverage-guided fuzzing and incremental test selection are still ahead.

1. Let both test programs accept the same external input, then add input generation and save failing cases for replay.
2. Integrate LibAFL or AFL++ to guide mutations using library coverage. Keep interface-specific rules so expected differences are separated from regressions.
3. Compare library versions before and after selected changes, then add dependency analysis to focus testing on affected interfaces.

Once these stages are working, we will evaluate checking time and detected regressions against a full-testing baseline, as planned in the proposal.
