# Changelog

All notable changes to Phantom32 are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project uses [Semantic Versioning](https://semver.org/).

---

## [3.9.0] - 2026-12-19

### Added
- `probe` and `stormdeauth` are now real active transmitters, not just
  detectors. `probe` floods randomised probe requests (random
  locally-administered source MAC + a rotating SSID pool); `stormdeauth`
  runs an 8-vector deauth/disassoc storm (deauth and disassoc, forward
  AP→STA and reversed STA→AP, targeted and broadcast, cycled across 802.11
  reason codes 1/2/4/7) with `bssid=`/`sta=`/`channel=` parameters. Both
  keep their existing detection logic and expose start/stop through the
  registry, serial CLI and HTTP (`/api/pfl/start|stop`, `/api/das/start|stop`).
- `scripts/tool_capability_contract.py`: a static check, now a CI job, that
  proves every registered tool calls the hardware primitive its
  `(radio, passive)` declaration implies — an "attack" tool that only
  detects, or a dead stub, fails CI without anything being run. Passes
  83/83 with 0 violations.
- Native tests for the new transmitters' start/stop lifecycle, MAC-query
  parser and 802.11 frame builders (over-the-air emission remains the
  hardware-in-the-loop harness's job).

## [3.8.0] - 2026-12-17

### Added
- Integrated the extended tool suite (47 modules) that previously shipped as
  uncompiled source: advanced 802.11ax/6E/7 and WPA3/OWE/DPP tooling (TWT,
  MU-BAR/MU-EDCA, spatial reuse, BSS color, MLO/FILS/FTM probes, SAE/OWE floods,
  ANQP/NAI/HS20, ADDBA, CF-End, PS-Poll, NDP spoof, SA Query, roam trigger,
  token exhaust) plus recon/profilers (RF monitor, freq scanner, jamming
  detector, cert scanner, QoS/airtime/TXOP/LLC/CSI profilers, AP cloner, VLAN
  tracker, automation engine, scan scheduler, watchdog). Compiled into PSRAM
  (WROVER/S3-class) builds only; LITE boards keep the ~36-tool core set.
- Wired the suite into `g_tools[]` so it is reachable from the serial CLI and
  the on-device menu, not just HTTP: 44 of the 47 modules now register with
  start/stop (parameterised ones use the same defaults as their web routes).
  The three that remain web-UI-only are ap_cloner and data_exporter (they need
  arguments a bare `start <slug>` can't supply) and webui_capture (a page, not a
  tool). Also revived three previously-orphaned modules — skimmer_detector,
  tracker_scanner, rickroll — which were never compiled; they now build and are
  CLI/menu/HTTP-reachable on PSRAM boards.

### Fixed
- Dashboard modules no longer get stuck on BUSY from API requests being
  redirected to the dashboard: the 404 handler returned a 302 to `/dashboard`
  for *every* unmatched path, so `fetch()` followed it, received the dashboard
  HTML, and threw `Unexpected token '<'` in `r.json()` whenever a board didn't
  register an endpoint the UI polls. Unknown `/api/` paths now return a JSON
  404; only genuine page navigations are redirected. (Fixes #6.)
- Dashboard tool actions no longer return HTTP 403: `am_check_csrf()` now also
  accepts a verified same-origin request (Origin/Referer host matches the Host
  header) as CSRF proof, so the device's own pages — which POST via `fetch()`
  without a custom header — work while cross-site forgery stays blocked. The
  explicit `X-CSRF-Token` header/body path is unchanged for API clients.
  (Collects the `Origin`/`Referer` request headers to enable the check.)

### Security
- Require auth on previously unauthenticated data routes: `/api/cfg/all`,
  `/api/eap/sessions`, `/api/eap/log`, `/api/etd/all`, `/api/et/status`,
  `/api/et/creds` (was exposing captured portal credentials), `/api/pmk/status`.
- CSRF-protect POST routes (`auth_check_post`) on the rate limiter and safety
  (set/block/unblock) endpoints.
- Escape SSIDs, BSSIDs and reasons in the evil-twin web UI (fixes stored XSS via
  a crafted SSID) and JSON-escape the config export/get responses.
- Clamp operator inputs: safety rates (0–65535), channel-hop dwell (50–5000 ms),
  and evil-twin channel (1–14).
- Lockout hardening: records with a failure inside the lockout window are never
  evicted, so an attacker can't reset another client's fail count by cycling IPs.
- Remove the AP-password settings field and the hardcoded `phantom32` default;
  redact the device-generated password from committed docs.
- Pass the `hil.yml` workflow input via an env var (fixes Actions script
  injection) and wipe the temporary signing key on exit in `release.yml`.

## [3.7.0] - 2026-12-13

### Added
- **USB-serial CLI / browser console control** — the project site's Web Serial
  console now drives the full command set over USB, so a tethered board is
  controllable without joining its WiFi AP. The on-device dashboard at
  `192.168.4.1` is unchanged (second way in, not a replacement).
- **`-Werror` on firmware source** (`-Wall -Wextra` via `build_src_flags`) —
  warning-clean across the full board matrix (Xtensa classic/PSRAM, ESP32-S3,
  RISC-V C3/C6); the vendored Arduino framework keeps its own flags.

### Fixed
- **Firmware signing payload cap** raised to 2 MiB on both the signer and the
  on-device `FirmwareVerifier` (kept in lockstep) so the PSRAM ESP32-S3 images
  (~1.64 MB) sign and verify instead of being rejected as "too large".
- **network_topology_live** — `ntl_edge_count` was `uint8_t` against a 256-entry
  table, so the full-table guard could never fire and the counter wrapped,
  silently overwriting edges. Widened to `uint16_t`.
- **device_tracker** — on restart, `memset` used `sizeof(pointer)` on the PSRAM
  heap arrays and cleared only 4 bytes; now clears the full arrays, null-guarded.
- **RouteRegistry** — `strncpy` could leave `description` non-null-terminated in
  full builds.
- Removed dead code and an orphaned, never-included parallel serial-CLI file
  (`src/cli_handler.h`).

### Added
- **FirmwareVerifier** (`src/core/FirmwareVerifier.h`) — Ed25519 signature verification
  over SHA-256 digests with PH32 image format, enforced before flash via BrowserFlasher
  integration. 20 unit tests.
- **Fault injection test suite** (`test/test_fault_injection/`) — 23 deterministic tests
  across 8 scenarios: TransactionalNvs interrupts, BrownoutGuard recovery, ResourceBudget
  violations, RecoveryEngine state transitions, SimulationEngine cascading faults,
  EventBus under load, BrowserFlasher write failures, and recovery snapshots.
- **Hardware validation procedures** — 72-hour and 7-day soak test plans, power-loss
  recovery procedures, brownout testing, and NVS write interruption protocols added
  to `docs/hardware-validation.md`.
- **CODE_OF_CONDUCT.md** — Contributor Covenant v2.1
- **CITATION.cff** — machine-readable citation metadata
- **Example module** (`examples/custom_module/`) — reference implementation showing
  LITE-aware buffer sizing, JSON export, and integration checklist

### Added
- **Hardware validation results** (`docs/hardware-validation.md`) — ESP32-WROOM-32D
  (rev3 @ 240 MHz, 4 MB flash) tested 2026-11-25:
  - Boot: chip detected, free heap 162,232 bytes, HTTP server started, Aegis active
  - AP password `<device-generated-password>` (12-char device-unique, not "phantom32") confirmed
  - NVS persistence: identical credentials after RTS reboot, "[AUTH] Credentials loaded from NVS"
  - RAM: 35.3% used; Flash: 85.0% used; all within budget

### Security
- **PlatformIO upgraded to 6.2.0** — resolved DEP-001: previously flagged 16 CVEs
  in PlatformIO 6.1.16 transitive deps. 6.2.0 ships updated `bottle==0.13.*`,
  `starlette<2`, `uvicorn<1`, and tighter dependency pins. All 13-board CI builds
  validated against the new version.

### Added
- 16 new targeted branch-coverage tests in `test_auth_manager.cpp`:
  null token to `am_find_session`, wrong-length token, `am_create_session` with null
  IP, `am_invalidate_session` not-found path, `am_session_valid` null token, session
  valid at exact TTL boundary, lockout table full (17th entry returns null),
  `am_record_success` for new IP (no-op), password too long, error messages for null
  / too long / needs digit / last_used updated, lockout at exact expiry time.
- 5 new targeted branch-coverage tests in `test_input_validator.cpp`:
  `check_ip` len > 15, `check_label` null, `check_label` high byte (c > 0x7E),
  `check_int_range` null, `check_int_range` with null output pointer.
- 1 new test `test_json_escape_cr` covering `\r` escape branch in `json_escape`.
- 4 new targeted branch-coverage tests in `test_evil_twin.cpp`:
  `et_html_escape` buffer-too-small path, `et_stop` from STOPPING state,
  `et_start` from STOPPING state, all-null `et_add_cred`.
- 4 new targeted branch-coverage tests in `test_rate_limiter.cpp`:
  `rla_find_or_add_ip` full table, `rla_check_http` when IP table is full,
  tool entry with `active=false` bypasses per-tool check, bucket consume
  when tokens exactly equal cost.
- `docs/release-checklist.md` — complete pre-release, tagging, post-release,
  and firmware provenance checklist.

### Security
- **API key printed in full on first boot** — first-boot serial log and
  `auth_print_credentials()` now print the full 64-char API key instead of a
  truncated 16-char prefix, eliminating the misleading "(full key via /api/auth/status)"
  comment that pointed to a handler that did not return the full key.
- **PBKDF2 work factor increased to 100,000 iterations** — raised from 10,000 to
  100,000 (10×) to meet the defensible minimum for constrained hardware. Login latency
  is ~1 s on ESP32 @ 240 MHz; brute-force cost increases proportionally.
- **AP password fail-closed** — `auth_get_ap_wifi_password()` now restarts the device
  instead of falling back to a known credential if `auth_init()` was not called first.
- **Session token removed from logs** — login success log no longer prints any portion
  of the session token; only the client IP is logged.
- **PBKDF2-HMAC-SHA256 password hashing** — replaced MAC-keyed HMAC with PBKDF2
  (100,000 iterations, 128-bit random per-device salt). Hash and salt stored in NVS;
  plaintext never stored. Salt regenerated on every credential reset or password change.
- **Per-device AP WiFi password** — replaced hardcoded `phantom32` with a device-unique
  12-char random password generated on first boot and stored in NVS.
- **Session token URL leak prevention** — `?token=` query parameter removed from
  `am_extract_token_from_request()`; only Cookie and Authorization Bearer accepted.
- **API key URL leak prevention** — `?apikey=` query parameter removed; only
  `X-Phantom32-Key` header accepted.

### Added
- `test/test_coverage/test_coverage.cpp` — 83 new branch-coverage tests targeting
  null-pointer guards, boundary lengths, loop exits, error-message paths, all JSON
  escape characters, rate-limiter edge cases, MAC address parsing, and IP validation.
  Raises branch coverage from 54% toward the 70%+ target.
- `docs/security.md` — Authentication Performance section: PBKDF2 latency table
  per chip, DoS concern and mitigation (IP lockout bounds per-IP compute at 5×1 s).
- `docs/sdkconfig-nvs-encryption-example.txt` — Reference sdkconfig for enabling
  NVS encryption and flash encryption via ESP-IDF CMake builds.
- `docs/dependency-inventory.md` — DEP-001 concrete resolution process: trigger
  condition, upgrade candidate criteria, 13-board validation cycle, close criteria.
- `test_security.cpp` — 48 new security-path unit tests covering: expired/invalid/revoked/
  replayed sessions, unauthorized access, malformed JSON, oversized inputs, rate-limit
  exhaustion, PBKDF2 properties (determinism, salt uniqueness, hex format), API key
  validation (timing safety, exact-length enforcement), concurrent session handling,
  and token format rejection.
- `.clang-format` — Google-based C++14 style config (100-column, 2-space indent).
  All 359 source files reformatted; CI enforces compliance on every push.
- CI: **secret scanning** (`gitleaks`) job runs on all pushes/PRs with full git history.
- CI: **dependency vulnerability scanning** (`pip-audit`) job audits Python CI dependencies;
  also generates a full PlatformIO transitive dependency report as a CI artifact.
- CI: **clang-format compliance** step in `lint` job rejects formatting violations.
- CI: **BUILD_MANIFEST.txt** added to every firmware artifact (git SHA, ref, PIO version,
  runner OS, build timestamp, workflow run ID).
- `docs/security.md` — Full security architecture reference including NVS/flash encryption
  support matrix and configuration guide per chip.
- `docs/testing.md` — Test strategy, coverage targets, and how to run tests.
- `docs/dependency-inventory.md` — Firmware and CI dependency inventory with CVE
  status, risk assessment, and unresolved findings register.
- `docs/hardware-validation.md` — Hardware validation status, checklist, and outstanding
  physical testing items.

### Changed
- `SECURITY.md`: updated "What NOT to Report" to reflect per-device AP password
  (no longer documents `phantom32` as the fixed password).
- `docs/hardware-compatibility.md`: "Erase everything" section notes that NVS is
  cleared on `erase_flash`, triggering new credential generation on first boot.

### Added
- `auth_manager.h` — Full HTTP authentication layer
  - Device-unique 12-char password generated on first boot (stored in NVS)
  - 256-bit session tokens stored in RAM only, expire after 30 minutes
  - IP-based lockout after 5 failed login attempts (5-minute cooldown)
  - Constant-time string comparison to prevent timing side-channels
  - Login portal with dark-themed, mobile-responsive HTML (served from PROGMEM)
  - Routes: `GET/POST /login`, `GET /logout`, `/api/auth/status`,
    `/api/auth/reset-creds`, `/api/auth/change-password`
- `rate_limiter_adv.h` — Per-tool TX rate limiting and HTTP rate limiting
  - Token bucket algorithm, per-tool and global TX budget (200 fps combined)
  - Per-IP HTTP request rate limit (300 req/min default)
  - Config persisted in NVS; routes: `/api/rla/status`, `/api/rla/global`,
    `/api/rla/tool`, `/api/rla/tool/reset`
- `input_validator.h` — Comprehensive input sanitization
  - Validates: SSID, MAC address, channel, integer ranges, IP address, label,
    deauth reason code, beacon interval
  - Sanitizes for JSON output (`iv_json_escape`) and HTML output (`iv_ssid_to_html`)
  - Self-test endpoint: `GET /api/iv/selftest`
- `PHANTOM32_LITE` mode for non-PSRAM boards
  - Guards all 13 analytics modules behind `#ifndef PHANTOM32_LITE`
  - Reduced static array sizes in `probe_flood.h`, `device_tracker.h`,
    `evil_twin.h`, `probe_harvest.h`
  - Non-PSRAM boards now use 34.9% RAM (114 KB / 320 KB)
- CI/CD via GitHub Actions (`.github/workflows/build.yml`)
  - Build matrix for all 13 PlatformIO environments
  - Cache PlatformIO packages for faster CI
  - Validate LITE/PSRAM coverage via Python config check
  - Static analysis: hardcoded credential check, `zmuldefs` warning
  - Upload firmware artifacts for `main` branch builds
- Unit tests (run on native env, no ESP32 required):
  - `test_frame_parsing.cpp` — 42 tests: frame type/subtype, MAC extraction,
    SSID extraction, HT/VHT/WPS detection, TSF/BI/sequence decoding
  - `test_input_validator.cpp` — 76 tests: all validation and sanitization paths
  - `test_device_tracker.cpp` — 28 tests: device deduplication, probe SSID list,
    AP tracking, RSSI history ring buffer
  - `test_auth_manager.cpp` — 29 tests: session lifecycle, IP lockout,
    password validation, constant-time comparison
  - `test_rate_limiter.cpp` — 21 tests: token bucket, per-tool limits,
    global TX budget, HTTP per-IP limits
  - `test_evil_twin.cpp` — 29 tests: credential ring buffer, log ring buffer,
    HTML escaping, state machine
  - `test_probe_flood.cpp` — 20 tests: SSID pool, client tracking,
    frame counters
- Professional repository files: `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`,
  `CHANGELOG.md`
- Architecture documentation: `docs/architecture.md`, `docs/api-reference.md`

### Changed
- `platformio.ini`: added `-DPHANTOM32_LITE` to all non-PSRAM environments
- `extended_modules.h`: restructured to conditionally compile all 13 analytics
  modules based on `PHANTOM32_LITE` flag
- `main.cpp`: wrapped `src_age_entries()` call in `#ifndef PHANTOM32_LITE`

### Fixed
- DRAM overflow on ESP32-WROOM-32D: was 256 KB over limit, now 34.9% used
- Duplicate macro definitions for `DT_MAX_APS` and `DT_MAX_ALERTS` in
  `device_tracker.h` (changed to `#ifndef` guards)

---

## [0.1.0] - 2024-01-01

### Added
- Initial firmware release with 13 Wi-Fi security research tools:
  - Beacon Spam
  - Deauth (targeted station deauthentication)
  - Evil Twin (rogue AP with credential capture portal)
  - Probe Flood (fake probe requests)
  - Probe Harvest (passive probe collection)
  - Device Tracker (STA/AP detection and tracking)
  - Channel Hopper
  - Aegis (passive defense detection)
  - KARMA Attack emulation
  - PMKID capture assistance
  - Multicast Tracker
  - Scan Result Cache
  - Source aging
- Web UI served from PROGMEM (dark-themed, mobile-responsive)
- LittleFS filesystem support
- NVS Preferences for persistent configuration
- FreeRTOS multi-task architecture
- Raw 802.11 frame injection via `esp_wifi_80211_tx()`
- Promiscuous mode frame capture via `esp_wifi_set_promiscuous_rx_cb()`
- PlatformIO build system with 13 board environments
- Initial support for: ESP32-WROOM-32D, NodeMCU-32, M5Stack, M5Core2,
  TTGO T-Display, T-Call, Heltec WiFi Kit 32, WROVER-KIT, ESP32-S3,
  ESP32-S3-DevKit, T-Display-S3, M5Stack CoreS3, ESP32-C3
