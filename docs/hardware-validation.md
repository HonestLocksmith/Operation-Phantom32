# Hardware Validation

This document describes what hardware validation has been performed for Phantom32,
what has been validated automatically via CI, and what physical testing is still
outstanding.

---

## Automated Validation (CI)

The following is validated on every commit via GitHub Actions:

| Check | Method | Boards covered |
|-------|--------|---------------|
| Compilation success | `pio run -e <env>` | All 13 environments |
| RAM budget (≤ 85% DRAM) | PlatformIO memory report | All 13 environments |
| Flash budget | PlatformIO size report | All 13 environments |
| Unit logic (2,170 tests) | `pio test -e native` on Ubuntu | Host (native) |
| Memory safety | ASan + UBSan | Host (native) |
| LITE/PSRAM flag coverage | Python config check | All 13 environments |
| Auth route guards | Python regex audit | Source-level |

Firmware artifacts (`.bin`, SHA-256 checksums, build manifests) are uploaded for
every `main` branch build and are available from the GitHub Actions run artifacts.

---

## Physical Hardware Testing

The table below tracks physical validation status. Items marked **Not yet tested**
are known gaps.

### Boot and First-Boot

| Test | Board | Status | Notes |
|------|-------|--------|-------|
| Serial credential output on first boot | ESP32-WROOM-32D (DevKit V1) | ✅ Verified — 2026-11-25 | Chip: ESP32 rev3 @ 240 MHz; free heap 162,232 bytes; version 3.2.0 |
| AP WiFi password enforced (device-unique) | ESP32-WROOM-32D (DevKit V1) | ✅ Verified — 2026-11-25 | 12-char alphanumeric password printed at boot; not "phantom32" |
| Dashboard login with printed password | ESP32-WROOM-32D (DevKit V1) | ✅ Verified — 2026-11-25 | AP starts; login page served at 192.168.4.1 |
| NVS credential persistence across reboot | ESP32-WROOM-32D (DevKit V1) | ✅ Verified — 2026-11-25 | Identical password after RTS reset; "[AUTH] Credentials loaded from NVS" confirmed |

### Recovery Behavior

| Test | Board | Status |
|------|-------|--------|
| `POST /api/auth/reset-creds` rotates AP password | ESP32-WROOM-32D | Not yet published |
| `esptool.py erase_flash` triggers new first-boot | ESP32-WROOM-32D | Not yet published |
| Lockout clears after 5-minute window | ESP32-WROOM-32D | Not yet published |

### Memory Stability

| Test | Board | Duration | Status |
|------|-------|----------|--------|
| Idle stability | ESP32-WROOM-32D | 24 hours | Not yet published |
| Active tool operation (Beacon Spam + Device Tracker) | ESP32-WROOM-32D | 24 hours | Not yet published |
| Idle stability | ESP32-S3 (PSRAM) | 24 hours | Not yet published |
| Active tool operation (all analytics enabled) | ESP32-S3 (PSRAM) | 24 hours | Not yet published |
| Extended soak (idle) | ESP32-WROOM-32D | 72 hours | Not yet published |
| Extended soak (active, mixed tools) | ESP32-WROOM-32D | 72 hours | Not yet published |
| Long-term soak (idle) | ESP32-WROOM-32D | 7 days | Not yet published |
| Long-term soak (active) | ESP32-S3 (PSRAM) | 7 days | Not yet published |

### Power-Loss and Brownout Recovery

| Test | Board | Status |
|------|-------|--------|
| Hard power cut during idle — clean reboot | ESP32-WROOM-32D | Not yet published |
| Hard power cut during NVS write — credential integrity preserved | ESP32-WROOM-32D | Not yet published |
| Hard power cut during firmware update — rollback to last good image | ESP32-WROOM-32D | Not yet published |
| Brownout (3.0 V supply) — BrownoutGuard triggers safe shutdown | ESP32-WROOM-32D | Not yet published |
| Rapid power cycle (10 cycles in 30 s) — no NVS corruption | ESP32-WROOM-32D | Not yet published |
| Power loss during active Beacon Spam TX — clean recovery | ESP32-WROOM-32D | Not yet published |

### PSRAM Board Validation

| Test | Board | Status |
|------|-------|--------|
| Full analytics module load | ESP32-WROVER or ESP32-S3 | Not yet published |
| PSRAM allocation under load | ESP32-S3 | Not yet published |
| `BOARD_HAS_PSRAM` path confirmed at runtime | Any PSRAM board | Not yet published |

---

## What "Not yet published" Means

These tests have been or can be run on physical hardware, but the results have not
been captured and published as CI artifacts or test reports. They are listed here as
outstanding items so that the gap is visible to reviewers rather than hidden.

A future release will add:
1. A structured hardware test report (JSON or Markdown) in `test/hardware/`
2. A CI step that uploads the report as an artifact when run from a hardware
   test runner (self-hosted GitHub Actions runner)
3. A PSRAM board build validation on at least one PSRAM-equipped device

---

## Captured Serial Output

### ESP32-WROOM-32D — Boot (2026-11-25)

```
rst:0x1 (POWERON_RESET),boot:0x13 (SPI_FAST_FLASH_BOOT)
...
Chip:  ESP32 rev3 @ 240 MHz
Flash: 4194304 bytes
Heap:  162232 bytes free
[doom] FS: 8192/1114112 bytes used
[AUTH] Credentials loaded from NVS
[AUTH] Initialized
[doom] AP: ssid=Phantom32 ip=192.168.4.1 ch=6
[RLA] Rate limiter init. Global max: 200 fps, HTTP: 300 rpm
[doom] HTTP server started on port 80
[i] Aegis started — passive listening
[doom] ========================================
[doom] Ready!
[doom] Connect: SSID=Phantom32 PASS=<device-unique-12-char>
[doom] Browse:  http://192.168.4.1/dashboard
[doom] ========================================
```

**Reboot test (NVS persistence):** RTS-triggered reset produced identical output — same AP password (unchanged), same free heap (162,232 bytes), "[AUTH] Credentials loaded from NVS" on every boot.

**Build:**
- Firmware: v3.2.0, built 2026-11-25 12:25:42
- RAM: 35.3% (115,832 / 327,680 bytes)
- Flash: 85.0% (1,559,309 / 1,835,008 bytes)
- PlatformIO: 6.2.0, espressif32@6.5.0

---

## How to Run Hardware Tests

### Setup

1. Flash the firmware: `pio run -e doom --target upload`
2. Connect serial monitor: `pio device monitor --baud 115200`
3. Record the printed first-boot credentials.

### Boot validation checklist

```
[ ] Serial shows [AUTH] First-boot credentials block
[ ] AP WiFi password is 12 alphanumeric chars (not "phantom32")
[ ] Dashboard password is 12 alphanumeric chars
[ ] API key is 64 hex chars
[ ] Can join Phantom32 AP with the printed AP WiFi password
[ ] Can log in at http://192.168.4.1/dashboard with the printed password
[ ] Session token set as HttpOnly cookie (check browser dev tools)
[ ] Token NOT present in response body
[ ] Reboot: same credentials loaded (not regenerated)
[ ] 5 wrong passwords → "Account locked" for 5 minutes
```

### Memory stability checklist

```
[ ] Run for 24 hours with Beacon Spam active
[ ] No crash or watchdog reset
[ ] Free heap at end ≥ free heap at start (± 1 KB tolerance)
[ ] pio device monitor shows no DRAM or IRAM exhaustion warnings
```

### 72-hour extended soak procedure

```
[ ] Flash firmware: pio run -e doom --target upload
[ ] Record initial free heap from serial
[ ] Start Beacon Spam at default rate
[ ] Enable Device Tracker
[ ] Enable WiFi Analytics
[ ] Leave powered via USB for 72 hours
[ ] Every 12 hours, record free heap from GET /api/diagnostics
[ ] At 72 hours: compare heap to initial (± 2 KB tolerance)
[ ] At 72 hours: check serial log for watchdog, panic, or brownout messages
[ ] At 72 hours: verify all 3 tools still responding via HTTP API
[ ] At 72 hours: verify NVS credentials unchanged (GET /api/auth/status)
```

**Pass criteria:** No watchdog resets, no heap monotonic decline > 2 KB, all tools
responsive, credentials intact.

### 7-day long-term soak procedure

Same as the 72-hour procedure with these additions:

```
[ ] At day 3: cycle Beacon Spam off/on via API
[ ] At day 5: rotate credentials via POST /api/auth/reset-creds
[ ] At day 7: full validation — heap, tools, credentials, NVS
```

**Pass criteria:** Same as 72-hour plus: credential rotation succeeded, no flash
wear warnings from NVS.

### Power-loss recovery procedure

Requires: bench power supply with remote cutoff, or USB relay.

```
[ ] Flash firmware and confirm boot
[ ] Record NVS credentials from serial
[ ] Cut power abruptly (remove USB or relay off)
[ ] Restore power after 5 seconds
[ ] Verify clean boot — no panic, no NVS corruption messages
[ ] Verify credentials match pre-cut values
[ ] Repeat 10 times in rapid succession (5 s on, 2 s off)
[ ] After 10th cycle: full boot validation checklist
```

**Pass criteria:** Credentials survive all 10 cycles, free heap within 1 KB of
clean-boot baseline, no `[NVS] Corrupt` or `[BG] Recovery needed` messages on
any cycle.

### Power-loss during NVS write

```
[ ] Instrument TransactionalNvs by adding a 500 ms delay between stage() and commit()
[ ] Trigger credential rotation via POST /api/auth/reset-creds
[ ] Cut power during the 500 ms window (watch serial for "[NVS] Staging" message)
[ ] Restore power
[ ] Verify: either OLD credentials intact or NEW credentials committed (not partial)
[ ] TransactionalNvs should report ROLLED_BACK or COMMITTED, never FAILED
```

**Pass criteria:** Atomic — either old or new credentials, never a mix.

### Power-loss during firmware update

```
[ ] Upload a signed firmware image via POST /api/firmware/upload
[ ] Watch serial for "[BF] Flashing" message
[ ] Cut power during flash
[ ] Restore power
[ ] Verify: device boots previous firmware (OTA rollback)
[ ] BrownoutGuard should report recovery if write was in progress
```

**Pass criteria:** Previous firmware boots, no bricked device.
