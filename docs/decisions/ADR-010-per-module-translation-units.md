# ADR-010: Per-module translation units (hybrid build)

**Status:** Accepted
**Date:** 2026-12-18
**Deciders:** Mehaan Minocha
**Amends:** ADR-009 (single-translation-unit amalgamated build)

---

## Context

ADR-009 recorded the firmware as a single-translation-unit amalgamation: nearly
every module lived in a `.h` compiled into `main.cpp`, and separate `.cpp`
translation units (TUs) were named as the future destination under its "revisit
criteria." As the codebase and its audience grew, the amalgamation's biggest
cost — a flat global namespace with no internal-linkage boundaries, where every
symbol across every module must be unique and any collision is a build break —
shifted from an occasional CI catch to the thing a reviewer notices first. A
conventional multi-file layout, where each tool is a translation unit with
file-private statics, is what a professional reader expects and what makes the
project legible as production firmware rather than one enormous sketch.

This ADR records the decision to move to that layout incrementally, what was
moved, and — importantly — the modules that deliberately stay header-only and
why, so the resulting **hybrid** is a designed boundary and not a half-finished
migration.

## Decision

Compile each cleanly-separable tool module as its own `.cpp` translation unit,
with its public entry points declared in a thin header and its state and helpers
given file-internal linkage in the `.cpp`. Extract the shared runtime state that
multiple modules depend on into dedicated foundation TUs. Keep `main.cpp` as the
aggregator for the compile-time tool registry (ADR-002), the web/UI layer, and
the modules that are deliberately not separated (below).

### Foundation TUs (shared state defined once)

- `src/core/module.cpp` — the tool registry arrays and the single-active-tool
  lock (`g_tools`, `g_tool_count`, `g_active`, the Wi-Fi suspend/resume hooks).
- `src/security/auth_manager.cpp` — authentication state and the session/CSRF
  check functions, so every route handler links one shared implementation
  instead of duplicating it into each TU.
- `src/core/capture.cpp` — the shared PCAP capture subsystem (file handle, byte
  counter, FS lock) that the capturing tools share.

### Modules extracted (35 tool TUs)

honeypot, i2c_sniff, spi_sniff, uart_bridge, pcap_mgr, sdcard_manager,
cc1101_subghz; the Wi-Fi attack/analysis tools karma, deauth_multi, mgt_flood,
null_flood, action_flood, nav_flood, btm_flood, chan_hop_deauth, csa_attack,
espnow_flood, assoc_flood, beacon_adv, beacon_spam, eap_flood, wpa3_flood,
handshake, pmkid_hunt, evil_portal; ble_spam; pentest_report; plugin_engine;
pentest_wizard; smartwatch_fingerprint; and the former PSRAM-arena cluster
evil_twin, probe_flood, deauth_storm, probe_harvest, device_tracker (see
"The PSRAM-arena cluster" below).

Each extraction preserves behavior: the public functions keep their names (the
registry references them unchanged), and only the `static` reservoir copies'
names ever collided — which they cannot now, because the amalgamation already
proved every compiled symbol unique.

### The PSRAM-arena cluster

Five modules — `evil_twin`, `probe_flood`, `deauth_storm`, `probe_harvest`,
`device_tracker` — stored their runtime state in a contiguous PSRAM arena that
`extended_modules.h::psram_alloc_all()` (ADR-005) allocated at boot by reaching
directly into each module's state pointer and type. That cross-module reach was
the only thing keeping them header-only. It is removed: each module now owns its
state privately in its `.cpp` and exposes an `X_psram_alloc()` that
`psram_alloc_all()` calls. Allocation stays **eager and in the same order** at
boot — only ownership moved, so there is no runtime-behavior change — while the
modules' internal types and state pointers are no longer public. LITE boards
keep their direct-static state (the alloc hooks are `BOARD_HAS_PSRAM`-only).

## What stays header-only, and why

These are deliberate boundaries, verified by build, not oversights:

- **`display_tft`** — its board-specific display framebuffer is a large static
  that the linker garbage-collects on TFT-less boards (e.g. `doom`). Giving the
  module an externally-referenced TU keeps that `.bss` resident and overflows
  internal DRAM on those boards. It is correct for it to remain a header whose
  statics are eliminated when unused.
- **The uncompiled module reservoir** — the root-level headers that are not
  `#include`d by any compiled TU (e.g. `evidence_packager.h`, `eap_timing.h`)
  are never compiled and need no extraction; they are kept intentionally
  (see project history) and cost nothing in the image.

## Rationale

- **Real internal-linkage boundaries.** Each module's helpers and state are now
  `static` within one `.cpp`, so the flat-namespace collision risk that ADR-009
  listed as its chief negative is gone for every extracted module. Adding or
  changing one no longer risks a name clash with an unrelated module.
- **Conventional, reviewable layout.** The project now reads as a normal
  multi-file C++ firmware: a header is an interface, a `.cpp` is its
  implementation.
- **Optimisation preserved without `-flto`.** The ESP32 Arduino build already
  compiles with `-ffunction-sections -fdata-sections` and links with
  `-Wl,--gc-sections`, so unreferenced functions and data are still dropped at
  link time across the new TU boundaries. Measured flash stayed flat across the
  extraction (doom ~87.8%→88.4%, m5cores3 ~93.4%→93.9%), confirming the
  dead-code elimination ADR-009 relied on survives the split. `-flto` was not
  needed.
- **Test parity unchanged.** The native test build (ADR-004) still compiles the
  same module sources; the 2170-case suite passes throughout.

## Consequences

**Positive:**
- Per-module internal linkage; symbol collisions between modules are
  structurally impossible rather than CI-caught.
- Smaller recompile surface: editing one extracted module rebuilds that TU, not
  the whole of `main.cpp`.
- The layout matches reviewer expectations for production firmware.

**Negative (accepted):**
- The build is now a **hybrid**, not uniform: `main.cpp` still amalgamates the
  registry, the web/UI layer, the reservoir, and the header-only exceptions,
  while tool modules are separate TUs. The two styles coexist and are documented
  here so the mix is understood.
- Include-order discipline still applies to the header-only portion and to any
  module that consumes another's types; the extracted modules make their
  dependencies explicit via their own includes instead of relying on the
  aggregation order.

## Follow-up

Done. The `extended_modules.h` PSRAM arena was refactored so each clustered
module owns and allocates its own state via a per-module `X_psram_alloc()` that
`psram_alloc_all()` calls at boot, removing the cross-module reach. `evil_twin`,
`probe_flood`, `deauth_storm`, `probe_harvest`, and `device_tracker` are now TUs
on the same footing as the rest. Every cleanly-separable compiled tool module is
a translation unit; what remains header-only (`display_tft`, the uncompiled
reservoir) is so by the deliberate boundaries documented above, not by backlog.
