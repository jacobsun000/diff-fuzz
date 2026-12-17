#set document(title: "Incremental Differential Fuzzing for Fast Validation of Systems-Library Changes", author: ("Jacob Sun", "Zhengyi Lu"))
#set page(paper: "us-letter", margin: (x: 1in, y: 1in), numbering: "1")
#set text(font: ("Libertinus Serif", "New Computer Modern"), size: 10.5pt, fill: black)
#set par(justify: true, leading: 0.62em, spacing: 0.95em)
#set heading(numbering: "1.1")
#show heading.where(level: 1): it => block(above: 1.4em, below: 0.7em, text(size: 13pt, it))
#show heading.where(level: 2): it => block(above: 1.1em, below: 0.6em, text(size: 11pt, it))
#show raw.where(block: true): it => block(fill: luma(246), stroke: 0.5pt + luma(200), inset: 7pt, radius: 2pt, width: 100%, text(size: 8.6pt, it))
#show raw.where(block: false): it => text(size: 8.8pt, it)
#show figure.caption: it => text(size: 9pt, it)
#set table(stroke: (x, y) => (top: if y == 0 { 0.8pt } else if y == 1 { 0.5pt } else { 0pt }, bottom: 0.8pt), inset: (x: 5pt, y: 3.5pt))
#show table: set text(size: 9pt)
#show link: it => text(fill: rgb("#1a4f8b"), it)

#align(center)[
  #text(size: 16pt, weight: "bold")[Incremental Differential Fuzzing for Fast Validation \ of Systems-Library Changes]
  #v(0.3em)
  #text(size: 11pt)[How much of a library should we retest after a commit?]
  #v(0.6em)
  Jacob Sun (#link("mailto:sun00572@umn.edu")[sun00572\@umn.edu]) #h(1em) Zhengyi Lu (#link("mailto:lu001031@umn.edu")[lu001031\@umn.edu]) \
  CSCI 5980: Safety and Verification Techniques for Systems Software \
  University of Minnesota · December 16, 2026 \
  Code and evidence: #link("https://github.com/jacobsun000/diff-fuzz")[github.com/jacobsun000/diff-fuzz]
]

#v(0.6em)
#block(inset: (x: 1.5em))[
  #text(size: 9.5pt)[
    *Abstract.* When a C library changes, re-running every test is slow, and running only "the tests near the change" risks missing something. We built a differential tester that runs the same inputs on musl before a commit, musl after it, and a fixed glibc reference, classifies each disagreement as introduced, resolved or unchanged, and uses coverage feedback to generate new inputs for 16 string, wide-string and number-parsing functions. A dependency analysis based on clangd and object-file symbol references picks which functions to retest. Over eight historical musl commits, fuzzing only the selected functions found exactly the same two behavior changes as fuzzing all 16 (our "full" scope, which is not the whole library) (a sign bug in `wmemcmp` and a base-1 bug in `strtol`), with identical input streams on every shared function. Incremental runs were about 2× faster when the dependency analysis was cached, but only 1.1–1.3× faster when it had to be recomputed. We also show a case the analysis cannot see: functions that reach a changed function only through a function pointer, such as `fread` calling `f->read`.
  ]
]

= The question

Imagine reviewing a one-line change to a C library. Which functions should you retest? Running the whole suite is the safe answer, but it is slow, and in one of our other projects (about 10–15 pull requests a day) a 5–10 minute full run per commit already slows review. Testing only the changed function is fast, but library functions call each other, so a change can surface far from where it was made.

Library boundaries are also where subtle bugs hurt. In a recent OpenSSH/musl advisory from Alpine Linux, OpenSSH could mistake an error marker returned by `crypt()` for a valid password hash in affected configurations @alpine. Nothing crashed; a caller simply misread a return value that differed from what it expected. This is the kind of bug we target: wrong return values, wrong stopping positions (`endptr`), wrong `errno`, wrong signs from comparison functions, and crashes or hangs. We do not test performance or thread safety.

We asked three questions:

- *RQ1.* How does coverage feedback change which inputs we test?
- *RQ2.* Does testing only the functions affected by a commit reveal the same behavior changes as testing every function?
- *RQ3.* Does it still save time once the cost of the dependency analysis is included?

Section @changes explains what changed after our presentation. The rest of the report follows the order of the presentation: the testing method (@method), the dependency analysis and its blind spot (@deps), the evaluation (@eval) and results (@results), and what we conclude (@conclusion).

== Changes since the presentation <changes>

After the presentation we reviewed our own evidence and found problems in it. The fuzzing results we showed covered only `strtol`, while the "full" run on the performance slide was the 739-function fixture suite, so the two halves of the talk measured different things. The performance figures on that slide (43 min 10 s against 41.8 s) could not be traced to any recorded run. The `wmemcmp` demo mixed measured coverage with simulated values without labeling them. We also found the `_GNU_SOURCE` problem described in @method, and the rule files used by the demo and by the main runner disagreed.

We fixed these by changing both the code and the tests. Fuzzing now runs inside the history comparison through validated input adapters, the rule catalog is checked against the comparator, the demo is labeled as recorded playback, and every number in this report comes from run `hist-20261216-211453`. The cost of doing this properly is scope. An adapter has to know each argument's type and contract, and we wrote and tested adapters for only 16 functions. *In this report, "full" fuzzing means all 16 of those functions, not all of libc.* The other 723 registered functions are still covered by the fixture audit, but they are never fuzzed and never counted as fuzzed. The fixture audit remains the only check that spans the whole catalog.

= Method <method>

== Differential testing with two libraries

musl and glibc are independent implementations of the C standard library. musl favors small, simple C code. glibc is larger and, on x86-64, selects hand-optimized assembly for most string functions at load time through `ifunc`. Because they are written independently, a disagreement between them is a useful signal @mckeeman, and a disagreement that appears or disappears across a musl commit is a stronger one.

We pin glibc 2.38 (commit `36f2487f`) and build every musl revision we study from source into `build/`; the host libc is never touched. Each test sends one input to separate C worker processes, each statically linked against one library, and compares what comes back. All workers run with `LC_ALL=C`, `TZ=UTC`, no core dumps, a CPU-time limit and a 2 GiB address-space limit, so differences in environment cannot masquerade as differences in behavior.

In the history experiments there are three workers: musl before the commit, musl after it, and glibc. Comparing both musl versions against the same reference tells us whether a commit *introduced* a difference (before agreed with glibc, after does not), *resolved* one (the reverse), left an old difference *persistent*, or *changed* it into a different disagreement.

== What counts as a match?

Comparing raw return values is wrong for many functions. `strcmp("abc", "abd")` may return −1 or −3; both mean "less than". We therefore attach a rule to every function (@rules). The rule catalog `rules/libc.json` has one entry for each of the 739 functions in our fixture suite, and the runner refuses to start if an entry is missing, duplicated or disagrees with the comparator code.

#figure(
  table(columns: (auto, 1fr), align: (left, left),
    table.header[*Function*][*What is compared*],
    [`strlen`, `strspn`, …], [exact value],
    [`strcmp`, `memcmp`, `wmemcmp`, …], [sign of the result only],
    [`strchr`, `strstr`, `wcsstr`, …], [offset from the start of the input, or NULL],
    [`strtol`], [value, number of bytes consumed, and whether `ERANGE` was set],
  ),
  caption: [Comparison rules for the fuzzed functions. Raw outputs are always kept alongside the interpreted result.],
) <rules>

The `strtol` rule needed care, because the standards leave room for legitimate differences. musl reports `EINVAL` when there is no number to parse, which POSIX allows but does not require @posix, and glibc leaves `*endptr` unset when it rejects a base. Comparing these raw would flood the report with expected differences, so the semantic view compares only value, consumed length and `ERANGE`, while the raw view is still recorded. We also hit a trap worth knowing about: with `_GNU_SOURCE`, glibc 2.38 silently redirects `strtol` to the C23 version `__isoc23_strtol`, which accepts a `0b` binary prefix. Our first fuzz worker reported spurious differences on inputs like `"0b1"` until we compiled it with `_DEFAULT_SOURCE` instead.

For ordering functions we report one more category. If musl's result changes magnitude but keeps its sign (for example −32 becomes −1), the observable ordering is the same, so we count it as *magnitude-only* rather than as a behavior change.

== Coverage-guided differential fuzzing

The fixture suite has 2,473 hand-written examples for 739 functions. That is broad but shallow. For 16 functions (`strtol`, 12 string functions, `wmemcmp`, `wcsstr` and `wcswcs`) we also generate inputs with coverage feedback.

The fuzzer is written in Rust. It generates and mutates inputs, sends them in batches to the three workers through a small length-prefixed protocol, and keeps an input whenever *any* worker reaches an execution transition it has not seen before. A transition is a pair of consecutive instrumented program counters. Coverage is kept separately per function, library and revision, so new paths in musl and in glibc both count.

To get coverage only from the library code we care about, each worker contains two copies of the function under test: the normal library function, linked from the installed archive, and a second copy of the same source files compiled with GCC's `-fsanitize-coverage=trace-pc` @sancov. We rename the instrumented copy's symbols with `objcopy --redefine-sym` (for example `strlen` becomes `fz_strlen__strlen`) so both copies can live in one binary. For each input the worker calls both, checks that they agree, and returns the native result plus the transitions recorded during the instrumented call:

```c
void __sanitizer_cov_trace_pc(void) {
    if (!active) return;                       /* only inside the target call */
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    uintptr_t from = previous;
    previous = pc;
    /* insert (from, pc) into an open-addressing hash table of edges ... */
}
```

Before a campaign starts, we check that the instrumentation actually reaches the intended code: the instrumented copy must report at least one transition on the seed inputs, and `addr2line` must place every recorded PC in the expected source files. A worker that reports no coverage is treated as an execution error, not as a pass. One limitation is unavoidable: glibc's optimized string functions are assembly, so their feedback comes from glibc's generic C version of the same function. The reports say so, and the differential result always uses the real, linked function.

Each function has an input *adapter* that knows its argument types. Adapters reject inputs the function's contract forbids (an embedded NUL in a string, a length `n` larger than the buffer, a wide array whose byte length is not a multiple of four, a `strtol` base above 36) so that we never report undefined behavior as a difference. Buffers are placed right before a `PROT_NONE` guard page, so a read past the end crashes instead of silently reading neighbor memory. Seeds include boundary values for every base, `WCHAR_MIN` and `WCHAR_MAX`, equal prefixes, and arrays that differ only near their end.

Each function's random stream is seeded from the base seed and the function name only, and the fuzzer records SHA-256 chains over the ordered inputs and outcomes. This turns "the full and incremental runs tested the same thing" from an assumption into a check (@results).

== Case study: musl commit `b928c723`

Our running example is a 2023 musl commit, "fix return value of wmemcmp for extreme wchar_t values" @musl:

```diff
 int wmemcmp(const wchar_t *l, const wchar_t *r, size_t n)
 {
 	for (; n && *l==*r; n--, l++, r++);
-	return n ? *l-*r : 0;
+	return n ? (*l < *r ? -1 : *l > *r) : 0;
 }
```

`wchar_t` is a 32-bit signed integer, so `WCHAR_MIN - WCHAR_MAX` overflows. Before the fix, comparing `WCHAR_MIN` with `WCHAR_MAX` returned +1, claiming the smallest value sorts after the largest. Any caller that sorts or searches wide strings with these values gets the wrong order. After the fix the answer is −1, which matches glibc. Our three-way comparison classifies this input as *resolved*.

= Choosing functions to retest <deps>

== Is retesting `wmemcmp` alone enough?

Regression test selection asks which tests can be affected by a change @rothermel. Here the answer is more than one function: `wcsstr` calls `wmemcmp`, and `wcswcs` is a wrapper around `wcsstr`, so the fix can change their results too. Our selector finds such callers in four steps:

+ `git diff` lists the changed files. If anything other than a C file under `src/` changed (for example a header), we give up and test everything.
+ clangd @clangd lists the functions defined in each changed file, and we confirm each one against the symbols in the compiled object file.
+ `nm` lists, for every object file in the build, which symbols it defines and which it references. Starting from the changed objects, we repeatedly add every object that references an already affected symbol.
+ The selected functions are the registered functions in that closure, taken over *both* revisions, because a commit can remove a call.

If a changed file was not compiled (on x86-64, musl's `memmove.c` is replaced by assembly), if clangd and `nm` disagree, or if the closure contains no registered function, the selector falls back to testing everything. For every selected function it records a witness path. For `b928c723` it selected exactly `wmemcmp`, `wcsstr` (via `wcsstr → wmemcmp`) and `wcswcs` (via `wcswcs → wcsstr → wmemcmp`).

Working at the object level over-approximates. Any function in an object that references the changed symbol is selected, whether or not it calls it. That costs time but does not miss anything that is visible in the symbol tables.

== What the analysis cannot see: calls through function pointers <fnptr>

During our presentation the instructor asked how the analysis handles calls through function pointers. The honest answer is: only partly. We tested it on musl commit `e7eeeb9f`, "avoid use of readv syscall in \_\_stdio_read backend when not needed", which changes the low-level function that reads from a file descriptor into a `FILE` buffer. musl never calls `__stdio_read` by name from `fread`. Instead, opening a file stores its address in the `FILE` structure, and every reading function calls through that pointer:

```c
/* src/stdio/__fdopen.c: called by fopen() */
f->read = __stdio_read;

/* src/stdio/fread.c */
k = __toread(f) ? 0 : f->read(f, dest, l);
```

Storing the address leaves a symbol reference in `__fdopen.o`, so our closure does include `fopen`, `fdopen`, `stdin` and, through `stdin`, `getchar` and `scanf`: 81 symbols in total. But `fread.o`, `fgets.o`, `getc.o`, `fscanf.o`, `getline.o` and `ungetc.o` contain only an indirect call through `f->read`. They have no reference to `__stdio_read`, so none of them is selected, even though their behavior on any file opened with `fopen` depends entirely on it.

In this particular commit nothing was missed, by luck. None of the 81 affected symbols is in our registered function list, so the selector hit its "no registered function" fallback and tested everything. If `fopen` had been registered, the selector would have retested `fopen` alone and skipped every function that actually reads data.

The same blind spot applies to other indirect paths: callbacks registered with `atexit` or `pthread_once`, weak aliases resolved at link time, and glibc's `ifunc` selection. Clang-based call graphs have the same limitation, because the callee of an indirect call is not known statically. Possible fixes, none of which we implemented, are:

- fall back to a full run whenever a changed function's address is taken anywhere;
- treat every indirect call through a pointer of the matching function type as a potential call, as type-based call-graph construction and Clang CFI do;
- record, during a fixture run with trace-PC enabled, which public functions actually executed code in each object, and use that as a dynamic dependency map.

None of the eight commits in our evaluation reaches changed code through a function pointer, so the "zero misses" result in @results does not cover this case.

== How the runner fits together

#figure(
  block(width: 100%, inset: 6pt, stroke: 0.5pt + luma(180), radius: 2pt)[
    #set text(size: 8.6pt)
    #let b(body) = box(stroke: 0.6pt + luma(90), inset: (x: 5pt, y: 4pt), radius: 2pt, fill: white, body)
    #align(center)[
      #b[git diff \ two musl revisions] #h(3pt) → #h(3pt) #b[clangd + nm \ caller closure] #h(3pt) → #h(3pt) #b[∩ registered APIs \ (or fall back to all)] #h(3pt) → #h(3pt) #b[parallel jobs \ one per API]
      #v(4pt) ↓ #v(2pt)
      #b[musl before] #h(6pt) #b[musl after] #h(6pt) #b[glibc 2.38]
      #h(10pt) → #h(3pt) #b[rules + three-way \ classification] #h(3pt) → #h(3pt) #b[replay, minimize, \ report]
      #v(4pt)
      #text(fill: luma(70))[coverage from any worker → corpus (frozen per commit pair, merged after both policies finish)]
    ]
  ],
  caption: [Incremental runner. Python schedules; the Rust driver generates inputs, collects feedback and shrinks failures.],
) <arch>

Worker builds are cached under keys that include the compiler arguments, source digests, compiler version and protocol version, so a changed source file or flag forces a rebuild. The corpus of retained inputs persists across commits, but coverage IDs never do: inputs are replayed on each new revision to rebuild its coverage. For each commit pair the corpus is frozen read-only before either policy runs and new inputs are merged only after both finish, so the full and incremental runs start from exactly the same state.

= Evaluation design <eval>

We studied eight musl parent/child commit pairs (@pairs), listed with full hashes and a rationale in `experiments/history.json`. Two are known bug fixes, one changes a helper that reaches `strtol` only through internal callers, two change `strstr` without changing behavior, two force the fallback, and one is left unlabeled so we could not tune the method toward it.

#figure(
  table(columns: (auto, auto, 1fr, auto), align: (left, left, left, left),
    table.header[*Child commit*][*Label*][*Change*][*Selected (fuzzed APIs)*],
    [`b928c723`], [known fix], [`wmemcmp` result for extreme values], [`wmemcmp`, `wcsstr`, `wcswcs`],
    [`809ff8cf`], [known fix], [treat base 1 as an error in `strtol`], [`strtol` via `__intscan`],
    [`086542fb`], [caller impact], [uninitialized read in `shgetc`], [`strtol` via `__shlim`],
    [`122d67f8`], [control], [`strstr` shift optimization], [`strstr`],
    [`c53e9b23`], [control], [comment-only change in `strstr`], [`strstr`],
    [`4d0a8217`], [fallback], [aliasing fix in `memmove.c` etc. (not compiled on x86-64)], [all 16],
    [`725e17ed`], [fallback], [declaration removed from `string.h`], [all 16],
    [`593caa45`], [unlabeled], [signed overflow in `strstr`], [`strstr`],
  ),
  caption: [The eight parent → child pairs. Each parent is the child's direct parent.],
) <pairs>

We keep two denominators apart. The *fixture audit* runs all 739 registered functions and their 2,473 examples (older revisions lack a few newer functions; those are listed per pair, never silently dropped). The *fuzzing campaigns* cover only the 16 functions with adapters; we never count a fixture-only function as fuzzed.

For each pair we ran:

- the fixture audit, full and incremental;
- fixed-count fuzzing: 10,000 inputs per function, including seeds, with seeds 42, 43 and 44, under both policies;
- fixed-time fuzzing: 1 second per function under both policies;
- timing: five repeats under three cache conditions with the policy order alternating. *Cold* starts with an empty build cache and recomputes the dependency analysis. *Reuse* keeps the parent and glibc workers but rebuilds the child and recomputes the analysis. *Warm* reuses everything, as when the same pair is checked again.

Every distinct finding was replayed on all three workers outside the timed runs and then minimized. As a sanity check on the detection logic we also reran a small controlled experiment on byte arithmetic functions with injected changes. All runs used an AMD Ryzen 5 5600X (12 threads, 32 GB), GCC 16.2.1, clangd 23.1.4 and 12 parallel jobs. The full record is run `hist-20261216-211453`; the command is `python3 -B scripts/evaluate-history.py --manifest experiments/history.json`, and a compact copy of the evidence is in `experiments/evidence/`.

= Results <results>

== RQ1: What did coverage feedback change?

Coverage feedback found paths that fixed examples did not reach. In a dedicated `strtol` campaign (seed 42, 10,000 inputs up to 1,024 bytes), the boundary seeds reached 125 transitions in musl and 83 in glibc. Mutation added one more in musl and four in glibc, and the run kept 31 inputs. All 10,000 comparisons agreed. Separate gcov replays measured 52 of 104 branches in musl's `strtol.o` and `intscan.o`, and 45 of 110 in glibc's `strtol.o` and `strtol_l.o`.

Coverage can also tell us when to stop. For `strlen`, `strspn` and `strcspn` we scheduled fixed batches of examples and stopped each function once neither library gained new branches. That used 72 comparisons instead of 143 and reached the same 30/30 musl and 52/52 glibc branches in the generic C code.

The most useful result came from the history runs. The `strtol` base-1 fix (`809ff8cf`) was invisible to the fixture suite, because no hand-written example uses base 1. Every fuzzing campaign found it, 199 times per seed: for input `"0"` with base 1, musl before the fix returned 0 and consumed one byte with no error; after the fix it returned 0, consumed nothing and set `EINVAL`, matching glibc.

== RQ2: Did the selected functions catch the same changes?

Yes, on all eight pairs (@detect). Across three seeds and both policies, the full and incremental runs reported the same two changes and nothing else. On every function that both policies ran, their input and outcome digests were identical, so the incremental run did not just find the same bugs, it ran the same inputs and saw the same results. The full runs found no change in any function the selector skipped. Fixed-time runs, which do not share an input stream, found the same two changes.

#figure(
  table(columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, left, left, left),
    table.header[*Pair*][*Fixture inputs* \ full / incr.][*Fuzz inputs* \ full / incr.][*Fixture changes*][*Fuzz changes*][*Triggering inputs* \ (seeds 42/43/44)],
    [`b928c723`], [2,473 / 10], [160k / 30k], [`wmemcmp`], [`wmemcmp` resolved], [1,148 / 1,139 / 1,091],
    [`809ff8cf`], [2,457 / 108], [160k / 10k], [none], [`strtol` resolved], [199 / 199 / 199],
    [`086542fb`], [2,466 / 156], [160k / 10k], [none], [none], [—],
    [`122d67f8`], [2,459 / 5], [160k / 10k], [none], [none], [—],
    [`c53e9b23`], [2,469 / 3], [160k / 10k], [none], [none], [—],
    [`4d0a8217`], [2,459 / 2,459], [160k / 160k], [none], [none], [—],
    [`725e17ed`], [2,473 / 2,473], [160k / 160k], [none], [none], [—],
    [`593caa45`], [2,466 / 5], [160k / 10k], [none], [none], [—],
  ),
  caption: [Detection per pair. Full and incremental runs reported identical changes on every pair and seed. Misses: 0. False alarms on labeled pairs: 0. Fallbacks: 2.],
) <detect>

For `wmemcmp`, roughly 1,100 inputs per seed reversed their sign, all because the old subtraction overflowed for values far apart, as with `WCHAR_MIN` and `WCHAR_MAX`. About 5,950 more inputs per seed changed only in magnitude (for example `'A'` vs `'a'` went from −32 to −1). Counting those as changes would have inflated the finding six-fold without adding any new information, which is why we keep them separate. Both findings replayed on all three workers, and minimization kept their classification.

One item stays open. `pthread_mutexattr_getprotocol` fails its fixture example with the same error on both old revisions in two pairs. Because it fails identically before and after, it is not a change, and we report it as an unresolved execution error rather than hide it.

These results say nothing about the function-pointer case in @fnptr. None of the eight commits exercises it, so "zero misses" holds for these commits and should not be read as a recall rate.

== RQ3: Was selecting functions worth the time?

#figure(
  {
    let full = 1.597
    let scale = 9cm / full
    let row(label, v, shade) = (
      align(right, text(size: 9pt, label)),
      align(left, stack(dir: ltr, spacing: 4pt, rect(width: v * scale, height: 0.42cm, fill: shade, stroke: none), text(size: 9pt)[#v s])),
    )
    grid(columns: (3.4cm, 1fr), row-gutter: 5pt, column-gutter: 6pt,
      ..row([Full (16) · warm], 1.597, rgb("#3b6ea8")),
      ..row([Incremental · warm], 0.747, rgb("#3b6ea8")),
      ..row([Full (16) · cold], 1.574, rgb("#9db8d9")),
      ..row([Incremental · cold], 1.432, rgb("#9db8d9")),
    )
  },
  caption: [Measured time (dependency analysis plus fuzzing, worker builds excluded) for `b928c723`, median of five repeats, 10,000 inputs per function. "Full" means the 16 fuzzed functions, not all of libc. Same linear scale for all bars.],
) <bars>

@bars and @timing show the trade-off. Recall that "full" here means the 16 fuzzed functions (@changes), so these timings say nothing about fuzzing all of libc. The full policy spends about 1.6–1.9 s fuzzing those 16 functions. The incremental policy fuzzes one to three, but first spends about 0.7 s on dependency analysis. With a warm cache that analysis is free and incremental runs were 2.0–2.5× faster. When the analysis had to be recomputed (cold and reuse), the gain shrank to 1.10–1.33×. On the fallback pairs the incremental run did the same work plus a little bookkeeping and was no faster. Every per-repeat ratio pointed the same way within each pair and condition, except for the fallbacks.

#figure(
  table(columns: (auto, auto, auto, auto, auto),
    align: (left, left, right, right, left),
    table.header[*Pair*][*Cache*][*Full, 16 APIs (s)*][*Incr. (s)*][*Paired speedup, median [min, max]*],
    [`b928c723`], [cold], [1.574], [1.432], [1.10 [1.09, 1.13]],
    [], [reuse], [1.639], [1.427], [1.14 [1.10, 1.43]],
    [], [warm], [1.597], [0.747], [2.14 [2.12, 2.34]],
    [`809ff8cf`], [cold / warm], [1.849 / 1.838], [1.582 / 0.924], [1.17 / 1.99],
    [`086542fb`], [cold / warm], [1.858 / 1.875], [1.585 / 0.911], [1.17 / 2.06],
    [`122d67f8`], [cold / warm], [1.826 / 1.822], [1.384 / 0.722], [1.32 / 2.52],
    [`c53e9b23`], [cold / warm], [1.826 / 1.825], [1.390 / 0.713], [1.31 / 2.54],
    [`593caa45`], [cold / warm], [1.829 / 1.841], [1.384 / 0.725], [1.31 / 2.55],
    [`4d0a8217`], [cold / warm], [1.856 / 1.851], [1.879 / 1.884], [0.99 / 0.99],
    [`725e17ed`], [cold / warm], [1.646 / 1.628], [1.635 / 1.653], [1.00 / 0.99],
  ),
  caption: [Medians of five repeats. Measured time is analysis plus campaign execution. End-to-end time, which adds about 9 s of worker preparation when cold, is in the evidence files.],
) <timing>

The absolute numbers are small because each campaign is only 10,000 inputs on fast functions. The ratio matters more: the dependency analysis costs about as much as fuzzing 6–7 extra functions, so selection pays off when the analysis can be reused or when the skipped work is large. The 43 min 10 s figure from our presentation is not comparable and is not used here (@changes).

The controlled arithmetic experiment behaved as designed. It has three candidate changes: an equivalent rewrite, an error in a shared helper that affects two functions, and a local error in a third. Both policies detected the three affected functions, with no misses and no false alarm on the equivalent rewrite.

= Conclusion <conclusion>

For the eight musl commits we studied, retesting only the functions reachable from the change through symbol references found every behavior change that fuzzing all 16 adapted functions found, with the same inputs and the same outcomes. The savings were real but modest, and they depended mostly on whether the dependency analysis could be cached. Coverage-guided fuzzing mattered more for detection than selection did for speed: it found the `strtol` base-1 fix, which our 2,473 fixture examples missed.

What we found:

- We rediscovered two real musl bugs from their fixes. The `wmemcmp` overflow reverses the order of extreme wide characters, which can break sorting and searching. The `strtol` base-1 bug made musl accept a base that POSIX says is an error. Both were already fixed upstream, so they are not new findings.
- We documented differences that are allowed by the standards but easy to trip over: musl's `EINVAL` on empty input, glibc leaving `endptr` unset on `EINVAL`, and glibc 2.38's silent switch to C23 `strtol` under `_GNU_SOURCE`.
- We found no new bug in the pinned musl or glibc.

What we do not claim:

- Fuzzing covers 16 functions, not all of libc. For the other 723 registered functions we only ran the fixed examples.
- Finite testing does not prove the libraries are equivalent, even on the 16 fuzzed functions.
- Eight commits are not enough to estimate how often selection misses a change, and none of them reaches changed code through a function pointer, which our analysis cannot track (@fnptr).
- glibc coverage for string functions comes from its generic C code, not the assembly that actually runs.
- Timings apply to this machine, this job count and these cache states.

Compared with our proposal, we used GCC trace-PC instrumentation and our own Rust driver instead of AFL++ or LibAFL, because we needed two libraries and two revisions in one worker with separate coverage namespaces, and we did not attempt the optional LLM-assisted target selection. The next step we would take is to close the function-pointer gap, most simply by falling back to a full run whenever a changed function's address is taken, and then to evaluate on commits that touch `stdio`.

= Reproducing the results

The repository (#link("https://github.com/jacobsun000/diff-fuzz")[github.com/jacobsun000/diff-fuzz]) contains the runner, the rule catalog, the commit manifest and compact evidence for run `hist-20261216-211453`. After building glibc and musl with `scripts/build-libs.sh`:

```sh
python3 -B scripts/libc-suite.py --history 4724793f b928c723 --workload fuzz
python3 -B scripts/evaluate-history.py --manifest experiments/history.json
```

The first command runs the fuzzing audit (both policies) for the `wmemcmp` fix in under a minute once both revisions are built; the second reruns the full evaluation in about 30 minutes on our machine. The live demo in our presentation replayed a recorded `wmemcmp` run with a presentation timer; it is labeled as playback and is not part of any measurement.

#bibliography("report.bib", title: "References", style: "ieee")
