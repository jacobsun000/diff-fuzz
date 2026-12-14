# Progress Report: Incremental Differential Fuzzing

For course CSCI5980: Safety and verification techniques for systems software

**Team Members:** Jacob Sun (<sun00572@umn.edu>), Zhengyi Lu (<lu001031@umn.edu>)

**Current status.** We now have automated input generation and coverage-guided differential testing for `strtol`. The Rust runner sends the same input to locally built musl 1.2.5 and glibc 2.38, then compares the returned value, consumed bytes, and range errors. It also detects crashes and timeouts.

**Coverage-guided testing.** We instrumented the libraries' `strtol` implementations and collect coverage only during the target call. Inputs that reach a new execution transition in either library are saved for further mutation. After the boundary cases, the runner chooses corpus mutations 90% of the time and fresh random inputs 10% of the time. We implemented this in Rust without integrating LibAFL or AFL++.

**Tests and results.** We ran two tests with seed 42, each using 10,000 inputs of up to 1,024 bytes:

- **Random testing:** All inputs matched between the libraries, taking about 24.7 seconds.
- **Coverage-guided testing:** All inputs matched, taking about 27.9 seconds. The run retained 31 inputs and reached 126 musl transitions and 87 glibc transitions. Mutations added one musl transition and four glibc transitions beyond the boundary cases.

The original 18 tests still produce **14 matches and 4 expected differences**. We also checked 54 inputs per library against uninstrumented builds and obtained identical outputs. These results confirm that mutations reach additional paths, but do not yet show better bug detection than random testing. Coverage is limited to the selected `strtol` code.

**Reproducibility.** Failures are saved with their inputs, outputs, version information, and replay commands. Optional shrinking reduces failing inputs while keeping the originals. Two 1,500-input runs produced identical coverage records and saved inputs. Automated tests, formatting, Clippy, and shell syntax checks pass.

**Next steps.**

1. Extend input generation and coverage collection to more interfaces, starting with `crypt`.
2. Compare library versions before and after changes, then use dependency analysis to select affected interfaces.
3. Measure checking time and detected regressions against a full-testing baseline.
