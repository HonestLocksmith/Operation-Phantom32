# ADR-009: Single-translation-unit (amalgamated) firmware build

**Status:** Accepted — amended by ADR-010 (per-module translation units)
**Date:** 2026-12-17
**Deciders:** Mehaan Minocha

---

## Context

The firmware is assembled by `#include`-ing every module header into a very
small number of translation units — in practice `src/main.cpp` (which includes
the module reservoir, the `src/core/` runtime, and the web/UI layer) plus
`src/bypass.cpp`. The great majority of the codebase lives in `.h` files that
are compiled as part of that one main translation unit rather than compiled
separately and linked. The result is effectively a **unity build** (also called
an amalgamation): the compiler sees almost the whole program at once.

This is a natural consequence of two earlier decisions — header-only,
platform-agnostic modules (ADR-001) and the compile-time tool-module registry
(ADR-002) — but it is an architectural choice in its own right and it is the
one most likely to surprise a reviewer who expects a conventional multi-file,
separately-compiled C++ project. This ADR records why the project keeps it,
and the costs it accepts in exchange, so the choice is deliberate and legible
rather than assumed to be an accident of organic growth.

The forces at play:

- The deliverable is a **single, statically-linked firmware image**. There is
  no dynamic linking, no shared library, and no partial deployment on an ESP32;
  the whole program is flashed as one binary.
- The Arduino/PlatformIO model is already "one sketch is one translation unit."
  The project scales that model up rather than fighting it.
- Build time for the whole firmware is ~15–25 s per board even as one TU, so
  the usual motivation for separate compilation (fast incremental rebuilds of
  large codebases) is weak here.
- The same source must also compile as a native host binary for testing
  (ADR-001, ADR-004), which is simplest when modules are self-contained headers.

## Decision

Keep the firmware a single-translation-unit amalgamation: modules are
header-only and aggregated into `main.cpp` (and the aggregation headers such as
`extended_suite.h`), rather than compiled as separate `.cpp` translation units
and linked.

This is a conscious, documented choice, not a default. It is revisited under
the criteria below.

## Rationale

- **Whole-program optimisation for free.** With one TU the compiler inlines
  across module boundaries and the linker garbage-collects every unreferenced
  `static` function and object. This is measurable: integrating the 47-module
  extended suite added ~0 flash on boards that do not register those tools,
  because their uncalled statics are dropped at link time. Separate compilation
  would require `-flto` and `-ffunction-sections`/`--gc-sections` to approach
  the same result.
- **One binary, one build graph.** No link order to manage, no per-module
  library targets, no header/implementation drift. The build is `#include` and
  go.
- **Established precedent.** Amalgamation is a recognised, respected technique
  for single-binary C/C++ software — SQLite ships as one amalgamated `sqlite3.c`
  for exactly these reasons (optimisation, simplicity of consumption), and unity
  builds are common in embedded and game codebases.
- **Test parity.** Header-only modules compile unchanged into the native test
  binary (ADR-001), so coverage is measured on the real firmware source.

## Consequences

**Positive:**
- Aggressive cross-module inlining and dead-code elimination without extra
  link flags; unused tools cost no flash.
- Trivial build graph; adding a module is one `#include` plus one
  `tool_register(...)` (ADR-002).
- The native test build (ADR-004) compiles the same sources.

**Negative (accepted):**
- **No incremental compilation.** Any change recompiles the whole main TU — an
  effectively full rebuild. Accepted because a single-board build is ~15–25 s
  and CI parallelises across boards.
- **Flat global namespace.** Every symbol across every included module must be
  unique; there is no per-file internal linkage boundary protecting against
  collisions. This is the root cause of the occasional symbol clash when a new
  module is wired in (e.g. a generic `af_` or `AP_MAX_CLIENTS` colliding with an
  already-included module). It is mitigated, not eliminated — see below.
- **Include-order sensitivity.** A module that uses another's types must be
  included after it. Mitigated by `#pragma once` and by keeping cross-module
  dependencies explicit in the aggregation headers.
- **Resident static `.bss` accumulates.** Every compiled-in module contributes
  its static state to one image, so feature-rich boards face internal-DRAM
  pressure (the framework cannot place static `.bss` in PSRAM — see ADR-005).
  Mitigated by gating the heavy suite behind PSRAM (`!PHANTOM32_LITE`) and
  right-sizing per-module buffers.

**Mitigations in force:**
- `-Werror` on project sources and a 13-board CI matrix catch collisions,
  include-order faults, and over-budget `.bss`/flash before merge.
- Per-module symbol prefixes (`bfl_`, `jd_`, `g_rfm`, …) as a naming discipline
  for the flat namespace.
- The tool-module registry (ADR-002) gives modules a uniform, discoverable
  entry contract despite living in one TU.
- The modular directory structure (ADR-006) keeps the source navigable even
  though it compiles as one unit.
- PSRAM gating and the DRAM-budget rules (ADR-005) bound the resident-state
  cost on each board class.

## Alternatives not taken

**Separate `.cpp` translation units with link-time composition.** The
conventional layout: each module a `.cpp`/`.h` pair compiled independently and
linked. Rejected for now because, for a single-binary target that already builds
in seconds, it trades away free whole-program optimisation and build simplicity
for faster incremental builds the project does not need — and it would still
require LTO to match the current code-size behaviour. It remains the obvious
destination if the revisit criteria below are met.

**Per-module static libraries.** Rejected as heavier than option above with no
additional benefit for a monolithic firmware image.

## Revisit criteria

Move to separate translation units (with `-flto` to preserve optimisation) when
any of the following holds:

- Full-firmware build time exceeds ~60 s per board and slows the edit/test loop.
- Symbol-collision maintenance when adding modules becomes a recurring cost
  rather than an occasional one caught by CI.
- A future target requires partial/over-the-air module loading, which a single
  static image cannot provide.

Until then, the amalgamation is the intentional architecture, and its costs are
the ones enumerated above — not oversights.
