# Phantom32

All-in-one ESP32 wireless security firmware. WiFi deauth, beacon spam, BLE attacks, AirTag tracking, skimmer detection, PCAP capture, and a lot more — over 80 tools in total. Everything runs from a web dashboard served from the ESP32 itself, no app needed.

[![CI](https://github.com/MehaanM/Operation-Phantom32/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/MehaanM/Operation-Phantom32/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Platform: ESP32](https://img.shields.io/badge/platform-ESP32-red.svg)](https://www.espressif.com/en/products/socs/esp32)
[![PlatformIO](https://img.shields.io/badge/build-PlatformIO%206.2.0-orange.svg)](https://platformio.org)
[![Tests](https://img.shields.io/badge/tests-2170%20passing-brightgreen.svg)](https://github.com/MehaanM/Operation-Phantom32/actions)
[![Downloads](https://img.shields.io/github/downloads/MehaanM/Operation-Phantom32/total?label=downloads&color=58a6ff)](https://github.com/MehaanM/Operation-Phantom32/releases)
[![Flash from Browser](https://img.shields.io/badge/flash-from%20browser-ff7b72.svg)](https://mehaanm.github.io/Operation-Phantom32/#flash)

**FOR AUTHORIZED USE ONLY. Only use on networks you own or have written permission to test.**
Read [LEGAL.md](./LEGAL.md) before using.

## Demo

[![Phantom32 Demo](https://img.youtube.com/vi/75shu5DCqmM/maxresdefault.jpg)](https://www.youtube.com/watch?v=75shu5DCqmM)

---

## What's the point?

I got tired of switching between Marauder, GhostESP, and other firmwares just to get different features. So I built one firmware that has everything. Flash it once and you're done.

| | Phantom32 | ESP32 Marauder | GhostESP | ESP32-DIV |
|---|---|---|---|---|
| Tools | **80+** | ~30 | ~40 | ~25 |
| Boards in CI | **13** | 3 | 4 | 2 |
| Automated tests | **2,170** | 0 | 0 | 0 |
| Browser flasher | **Yes** | Yes | Yes | Yes |
| Web dashboard | **Yes** | LCD only | Yes | Yes |
| Screen/keyboard UI | **Yes** (OLED + TFT) | LCD only | No | No |
| BLE attacks | **Yes** | Yes | Yes | No |
| WPA3 tools | **Yes** | No | No | No |
| Skimmer detector | **Yes** | No | No | No |
| AirTag scanner | **Yes** | No | No | No |
| PCAP export | **Yes** | No | Yes | No |
| Sub-GHz (CC1101) | **Yes** | No | No | No |
| SD card logging | **Yes** | No | No | No |
| Plugin scripting | **Yes** | No | No | No |
| Pentest reports | **Yes** | No | No | No |

The tool count is the number of start endpoints the firmware actually exposes — count them yourself with `grep -rhoE '/api/[a-z0-9_]+/start' src | sort -u | wc -l`. The competitor numbers are my best estimates from their docs, so treat those as rough.

**What it doesn't do:**
- Not faster or stealthier than other tools at any specific technique — limited by the ESP32's WiFi stack
- Not a replacement for professional audit tools — it's a pocket device for messing around on your own network
- No stability test data published yet

---

## Tools

### WiFi (70 tools)

Beacon spam, deauth, evil twin, probe flood/harvest, device tracker, channel hopper, KARMA, PMKID capture, handshake capture, CSA/BTM/EAP/auth/nav/action/WPA3/management flooding, deauth storm/multi/chan-hop, advanced beacons, SSID fuzzer, honeypot, ESP-NOW flood, PCAP capture, and Aegis (passive anomaly detection for deauth storms, rogue APs, etc).

On top of the classics, there's a full 802.11ax/6E/7 and WPA3/OWE/DPP suite: airtime and TWT attacks, MU-BAR and MU-EDCA abuse, spatial reuse and BSS color spoofing, MLO and FILS probes, SAE and OWE floods, and Hotspot 2.0 tooling (ANQP, NAI realm, HS20). That deeper protocol coverage is where most of the tool count comes from — it's **PSRAM-only** (compiled into WROVER/S3-class builds), so non-PSRAM LITE boards run the ~36-tool core set instead.

### Bluetooth (2 tools)

BLE advertisement spam (Apple/Samsung/Google spoofing) and Aegis BLE (scan anomaly detection).

### Defensive stuff

- **Skimmer detection** — scans for suspicious BLE devices at gas pumps/ATMs
- **AirTag/tracker scanner** — finds hidden Bluetooth trackers nearby
- **Aegis** — passive WiFi monitoring that alerts on deauth storms, rogue APs, KARMA attacks

### Display & Input

On-device UI for boards with screens or buttons — no phone/laptop needed to navigate tools:

- **OLED support** (SSD1306 128x64) — auto-detected via I2C. Heltec WiFi Kit 32, any board with an SSD1306 wired up
- **TFT support** (ST7789/ILI9341) — M5Stack Cardputer, T-Display, T-Display-S3, M5Stack Core/Core2/CoreS3
- **Button navigation** — 3-button (up/down/select) on M5Stack, single-button (short=cycle, long=select) on other boards
- **Menu system** — browse tools, start/stop them, view network info, heap usage, device stats

### Sub-GHz Radio (CC1101)

Wire up a CC1101 module ($3) and get 433/868/915 MHz capabilities:

- **Raw RX/TX** — receive and transmit on any frequency between 300-928 MHz
- **Signal recording & replay** — capture a signal and retransmit it
- **Frequency scanner** — sweep a range and visualize RSSI across the spectrum
- **Jammer detection** — monitors for sustained high-power interference

### SD Card Logging

Plug in an SD card for persistent storage beyond flash:

- **PCAP capture to SD** — full packet captures saved as standard .pcap files
- **Scan logging** — JSON-lines log of all scan results with timestamps
- **File browser** — list, download, and delete files from the web dashboard
- **Report storage** — pentest reports saved to SD for later retrieval

### Plugin Scripting Engine

Write your own automation scripts and upload them from the web dashboard:

- **Simple line-based language** — `start`, `stop`, `wait`, `loop`, `if_running`
- **Chain tool actions** — start a deauth for 10 seconds, stop it, switch to beacon spam
- **Persistent storage** — scripts saved to flash, survive reboots
- **Up to 16 scripts** with 64 lines each

### Automated Pentest Reports

One-click wireless security assessment that generates an HTML report:

- **AP scanning** — discovers all networks in range with encryption details
- **Vulnerability analysis** — flags open networks, WEP, WPA1, missing WPA3, hidden SSIDs
- **Risk ratings** — CRITICAL/HIGH/MEDIUM/LOW with affected network details
- **HTML report** — downloadable styled report with findings table and network inventory

### PSRAM-only extras

Boards with PSRAM (WROVER, S3) also get: per-tool TX graphs, per-BSSID RSSI history, sequence number tracking, STA/AP association tracking, and scan result caching.

The four features above — Sub-GHz radio, SD card logging, plugin scripting, and pentest reports — are also PSRAM-only, along with the advanced 802.11ax/6E/7 + WPA3/OWE/DPP tool suite described under WiFi. They add too much flash and RAM to fit the non-PSRAM (LITE) boards within budget, so they are compiled in only on PSRAM boards (WROVER/S3-class). LITE boards run the ~36-tool core set.

---

## Security

The web dashboard isn't just wide open — it has real auth:

- **PBKDF2-HMAC-SHA256** password hashing (100k iterations)
- Random 12-character password generated on first boot (unique per device)
- 256-bit session tokens, RAM-only, 30 min TTL
- IP lockout after 5 failed login attempts
- CSRF protection on all state-changing requests
- All inputs validated and sanitized

---

## Hardware

Works on any ESP32 board with 4MB flash. Tested on 13 boards:

| Board | Chip | PSRAM | Status |
|---|---|---|---|
| **ESP32-WROOM-32D (DevKit V1)** | ESP32 | No | **Hardware tested** |
| NodeMCU-32S | ESP32 | No | CI builds |
| M5Stack Basic/Gray/Fire | ESP32 | No | CI builds |
| M5Stack Core2 | ESP32 | No | CI builds |
| TTGO T-Display | ESP32 | No | CI builds |
| TTGO T-Call SIM800L | ESP32 | No | CI builds |
| Heltec WiFi Kit 32 | ESP32 | No | CI builds |
| ESP32-WROVER | ESP32 | 4MB | CI builds |
| ESP32-S3-WROOM-1 | ESP32-S3 | 8MB | CI builds |
| ESP32-S3-DevKitC-1 | ESP32-S3 | 8MB | CI builds |
| TTGO T-Display-S3 | ESP32-S3 | 8MB | CI builds |
| M5Stack CoreS3 | ESP32-S3 | 8MB | CI builds |
| Seeed XIAO C3 | ESP32-C3 | No | CI builds |

Boards without PSRAM run in LITE mode — core tools work, but analytics, Sub-GHz, SD logging, plugin scripting, and pentest reports are compiled out, and pool sizes are halved to fit in 320KB DRAM. See [docs/memory-constraints.md](./docs/memory-constraints.md) for the full breakdown.

---

## Quick start

```bash
git clone https://github.com/MehaanM/Operation-Phantom32.git
cd Operation-Phantom32

pip install platformio

# run tests (no hardware needed)
pio test -e native

# build and flash (ESP32-WROOM-32D)
pio run -e doom
pio run -e doom --target upload

# open serial to see your password
pio device monitor --baud 115200
```

Or just flash from your browser at [the website](https://mehaanm.github.io/Operation-Phantom32/#flash) — no install needed. Use Chrome or Edge (Web Serial doesn't work on Firefox/Safari).

After flashing, connect to the `Phantom32` WiFi network, go to `http://192.168.4.1/dashboard`, and log in with the password from serial.

For other boards: `pio run -e doom_wrover`, `pio run -e doom_s3`, etc. Full list in [platformio.ini](./platformio.ini).

---

## Architecture

```
  Your browser/phone
       │
       ▼
  ┌─────────────────────────────────────────────┐
  │  ESP32 — Phantom32                          │
  │                                             │
  │  WiFi AP ──▶ WebServer :80                  │
  │              auth + rate limiting            │
  │                     │                       │
  │              Route Dispatcher                │
  │              input validation                │
  │                     │                       │
  │         ┌───────────┴──────────┐            │
  │    Tool Modules          Diagnostics        │
  │    (29 WiFi + 2 BLE)     (PhantomDoctor,    │
  │                           RecoveryEngine)   │
  │                                             │
  │         FreeRTOS tasks                      │
  │         ESP32 SDK / Arduino                 │
  └─────────────────────────────────────────────┘
```

Each tool is a self-contained struct registered in a global array. Tools don't call each other's internals. All ESP32 SDK calls are behind `#ifndef PHANTOM32_NATIVE_TEST` so everything compiles and tests on your computer without hardware.

More detail in [docs/architecture.md](./docs/architecture.md).

---

## CI

Every push runs:

- 2,170 unit tests (native + AddressSanitizer + UBSan)
- Coverage check (85% line, 80% branch minimum)
- Static analysis + secret scanning (gitleaks on full history)
- Dependency audit (pip-audit)
- Build all 13 boards with firmware artifacts + SHA-256 checksums

---

## Known issues

Being honest about what doesn't work yet:

- Only the WROOM-32D has been physically tested. Everything else is CI-compiled only.
- No long-duration stability tests published
- No OTA updates yet
- BLE tools have minimal unit tests
- Native tests can't validate actual 802.11 frame injection or FreeRTOS timing
- Flash is 85% full on WROOM-32D LITE builds (~600KB headroom)

Full list: [github.com/MehaanM/Operation-Phantom32/issues](https://github.com/MehaanM/Operation-Phantom32/issues)

---

## Docs

| Doc | What it covers |
|---|---|
| [architecture.md](./docs/architecture.md) | System design, module map, auth flow |
| [installation.md](./docs/installation.md) | Full install guide with preflight checker |
| [hardware-compatibility.md](./docs/hardware-compatibility.md) | Per-board feature matrix |
| [hardware-validation.md](./docs/hardware-validation.md) | Physical test results |
| [memory-constraints.md](./docs/memory-constraints.md) | DRAM budget, LITE mode limits |
| [api-reference.md](./docs/api-reference.md) | HTTP API endpoints |
| [testing.md](./docs/testing.md) | Test strategy, coverage |
| [troubleshooting.md](./docs/troubleshooting.md) | Common issues |
| [faq.md](./docs/faq.md) | FAQ |
| [CHANGELOG.md](./CHANGELOG.md) | Version history |
| [SECURITY.md](./SECURITY.md) | Vulnerability reporting |
| [LEGAL.md](./LEGAL.md) | Legal stuff, don't skip this |

---

## Contributing

1. Run `pio test -e native` and `pio test -e native_asan` — 0 failures
2. Run `clang-format -i src/*.h src/*.cpp`
3. Add tests for new code
4. Update docs for behavior changes

Full guide: [CONTRIBUTING.md](./CONTRIBUTING.md)

---

## Credits

Built on: [ESP-IDF](https://github.com/espressif/esp-idf) · [NimBLE-Arduino](https://github.com/h2zero/NimBLE-Arduino) · [PlatformIO](https://platformio.org) · [Unity](https://github.com/ThrowTheSwitch/Unity)

Inspired by: [ESP8266 Deauther](https://github.com/SpacehuhnTech/esp8266_deauther) · PwnAgotchi · Flipper Zero

---

## License

MIT — see [LICENSE](./LICENSE).

Using this firmware on networks you don't own or don't have permission to test is illegal. Read [LEGAL.md](./LEGAL.md).
