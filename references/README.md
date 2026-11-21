# Pinned library references

These are independent Git checkouts, excluded from the parent repository.
Build and hard-coded comparison instructions are in [the project README](../README.md).

| Directory | Tag | Commit | Clone source |
| --- | --- | --- | --- |
| `musl` | `v1.2.5` | `0784374d561435f7c787a555aeab8ede699ed298` | https://github.com/ifduyue/musl.git |
| `glibc` | `glibc-2.38` | `36f2487f13e3540be9ee0fb51876b1da72176d3f` | https://github.com/bminor/glibc.git |

musl includes history; glibc is a depth-one checkout. Fetch additional glibc
history before selecting historical changes for evaluation. Both checkouts
are intentionally detached at their release tags.

## Why these versions

The proposal links the [Alpine advisory of 2026-11-05](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/).
It describes a musl/OpenSSH interaction, not a unique affected musl release.
The [Alpine 3.22 package recipe](https://raw.githubusercontent.com/alpinelinux/aports/3.22-stable/main/musl/APKBUILD)
uses musl 1.2.5. This checkout is the upstream release, not Alpine's patched
package. Its SHA-256 and SHA-512 crypt implementations limit keys to 256 bytes
and return `"*"` on failure. The tag hash was also checked against
`https://git.musl-libc.org/git/musl`.

[OpenSSH 10.6p2](https://www.openssh.org/txt/release-10.6p2) supplies a caller-side
workaround. Do not label this checkout and a newer musl release as a verified
before/after fix pair without identifying and validating an actual musl fix.

glibc 2.38 is an intentionally older comparison baseline with its own
`libcrypt`. Its [release notes](https://github.com/bminor/glibc/blob/glibc-2.38/NEWS)
require `--enable-crypt` to build it. This allows direct library comparison
without silently substituting the host's libxcrypt. It is not an affected SSH
version or a claim about the glibc version deployed when the issue was reported.

## Recreate

Run from the project root, with the destination directories absent:

```sh
git clone --branch v1.2.5 https://github.com/ifduyue/musl.git references/musl
git -C references/musl checkout --detach 0784374d561435f7c787a555aeab8ede699ed298
git clone --depth 1 --branch glibc-2.38 https://github.com/bminor/glibc.git references/glibc
git -C references/glibc checkout --detach 36f2487f13e3540be9ee0fb51876b1da72176d3f
```

## Recommended first milestone

1. Build out of tree into project-local build/install directories; enable
   glibc crypt. Do not replace the host libc. Compile one C worker against
   each library and verify the actual loader/library paths or static linkage.
2. Use the existing Rust project as a subprocess coordinator. Send identical
   bounded inputs to both workers; record return bytes, applicable errno,
   consumed-input offsets, signals, and timeouts. Fix locale and environment.
   Avoid loading two libc implementations into the Rust process.
3. Start with `strtol` for execution/protocol validation, then `crypt` using
   `$5$`/`$6$` salts and key lengths 0, 1, 255, 256, 257, and 1024. Restrict
   rounds to a small test budget. Keep valid NUL-terminated storage and legal
   bases for `strtol`; compare offsets rather than pointer addresses.
4. Preserve raw crypt error markers as well as a normalized failure category.
   Add a local caller model checking that errors cannot authenticate an
   account with stored field `*`. A library output difference alone neither
   proves an authentication bypass nor establishes which implementation is
   wrong. Treat unspecified behavior separately from regression failures.
5. Save inputs, outputs, source revisions, compiler/flags, environment, and
   comparison-policy version. Acceptance: repeatable replay, expected boundary
   behavior, confirmed library linkage, and reliable timeout/crash handling.

Only then add coverage guidance and incremental API selection. Instrument the
library code under test, not just its wrapper; namespace each worker's coverage
map and retain inputs that add coverage to either side. For incremental tests,
compare musl-before, musl-after, and the fixed glibc reference, rather than
treating every pre-existing cross-library difference as a new regression.

## Candidate tools

- [LibAFL](https://github.com/AFLplusplus/LibAFL): a good fit for the Rust
  coordinator and custom two-worker coverage feedback; integration is project
  work, not an automatic semantic comparator.
- [AFL++](https://aflplus.plus/docs/): a practical initial coverage-guided
  baseline; dual-worker feedback still needs explicit integration.
- [Proptest](https://proptest-rs.github.io/proptest/intro.html): structured
  boundary generation and shrinking before coverage instrumentation is ready.
- [serde_json](https://github.com/serde-rs/json) and
  [clap](https://github.com/clap-rs/clap): structured replay artifacts and CLI.
- [Bear](https://github.com/rizsotto/Bear) and
  [Clang LibTooling](https://clang.llvm.org/docs/LibTooling.html): capture compile
  commands and analyze dependencies in the later incremental stage. Include
  headers, macros, aliases, assembly, and indirect calls in conservative fallback
  rules; an AST call graph alone is insufficient for libc.

No dependencies have been added yet. Validate instrumentation and sanitizer
compatibility per target; instrumenting a complete libc can require special
handling beyond ordinary application builds.
