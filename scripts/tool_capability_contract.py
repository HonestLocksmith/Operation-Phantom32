#!/usr/bin/env python3
"""Static tool capability contract — proves tools are wired without running them.

Every tool is registered with a (radio, passive) capability declaration and a set
of function pointers (setup/loop/routes/start/stop). This check parses all
tool_register({...}) sites, resolves each tool's implementation file(s) by the
common symbol prefix of its function pointers, and asserts that the deployed code
actually calls the hardware primitive its declaration implies:

  * radio=1, passive=false  (active WiFi)   -> must transmit / raise an AP
  * radio=1, passive=true   (passive WiFi)  -> must install capture or ingest frames
  * radio=2                 (BLE)           -> must call a BLE primitive
  * radio=0                 (non-802.11)    -> structural wiring only (bus/profiler/
                                               report tools are too varied to prove
                                               by primitive-grep; their behaviour is
                                               covered by the native unit suites)

This is the "works without running" gate: it catches a tool whose name/description
claims an attack but whose implementation only detects (or is a dead stub), which no
amount of booting would reveal unless you drove every tool on real hardware.

Exit status: 0 if every tool satisfies its contract, 1 (with a report) otherwise.
Run from anywhere: `python3 scripts/tool_capability_contract.py`.
"""
import re
import os
import sys
import glob

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(REPO, "src")


def read(p):
    return open(p, encoding="utf-8", errors="replace").read()


# ---- 1. parse all tool_register({...}) blocks from the two registration sites ----
reg_sources = [os.path.join(SRC, "main.cpp"), os.path.join(SRC, "extended_suite.h")]
blob = "\n".join(read(p) for p in reg_sources)


def split_top_commas(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return [x.strip() for x in out]


tools = []
for m in re.finditer(r"tool_register\(\{", blob):
    i = m.end() - 1  # at the '{'
    depth, j = 0, i
    while j < len(blob):
        if blob[j] == "{":
            depth += 1
        elif blob[j] == "}":
            depth -= 1
            if depth == 0:
                break
        j += 1
    inner = blob[i + 1 : j]
    fields = split_top_commas(inner)
    if len(fields) < 10:
        continue
    slug = fields[0].strip().strip('"')
    radio = fields[3].strip()
    passive = fields[4].strip()
    syms = [f.strip() for f in fields[5:10]]  # setup, loop, routes, start, stop
    syms = [s for s in syms if s and s != "nullptr"]
    tools.append({"slug": slug, "radio": radio, "passive": passive, "syms": syms})

print(f"parsed {len(tools)} tool registrations")

# ---- 2. resolve each tool's implementation files by symbol prefix ----
all_files = glob.glob(os.path.join(SRC, "**", "*.h"), recursive=True) + glob.glob(
    os.path.join(SRC, "**", "*.cpp"), recursive=True
)
file_text = {f: read(f) for f in all_files}


def common_prefix(names):
    names = [re.sub(r"W$", "", n) for n in names]  # strip wrapper 'W'
    if not names:
        return ""
    p = names[0]
    for n in names[1:]:
        while not n.startswith(p):
            p = p[:-1]
            if not p:
                return ""
    return p


def impl_files_for(tool):
    pre = common_prefix(tool["syms"])
    if len(pre) < 2:
        pres = [re.sub(r"W$", "", s) for s in tool["syms"]]  # fall back per-symbol
    else:
        pres = [pre]
    files = set()
    for p in pres:
        # a definition of a function whose name starts with the prefix
        rx = re.compile(r"\b[A-Za-z_][\w:<>*&\s]*\b" + re.escape(p) + r"\w*\s*\([^;{}]*\)\s*\{")
        for f, t in file_text.items():
            if os.path.basename(f) == "main.cpp":
                continue  # skip the amalgamation/wrapper site
            if rx.search(t):
                files.add(f)
    return pre, files


# ---- 3. capability contract ----
ACTIVE_WIFI = [
    "esp_wifi_80211_tx",
    "softAP",
    "esp_wifi_set_config",
    "esp_wifi_scan_start",
    "esp_wifi_action_tx",
]
PASSIVE_WIFI = ["esp_wifi_set_promiscuous", "esp_wifi_scan_start", "WIFI_PROMIS"]
BLE_PRIMS = ["NimBLE", "BLEDevice", "esp_ble", "esp_nimble", "ble_gap", "ble_hs", "advertis"]
# Real HW/OS effects for non-802.11 tools; deliberately NOT server.on/.begin (every
# tool registers HTTP routes, so those prove nothing).
NONRADIO_EFFECT = [
    "esp_now_send",
    "esp_now_init",
    "digitalWrite",
    "pinMode",
    "ledcWrite",
    "Wire.",
    "SPI.",
    "Serial1",
    "Serial2",
    "uart_driver",
    "xTaskCreate",
    "WiFiServer",
    "socket(",
    "listen(",
]
INGEST = ["_ingest(", "_observe(", "_note(", "_feed(", "_rx(", "_process(", "_track(", "_record("]


def has_any(text, prims):
    return any(p in text for p in prims)


violations, rows = [], []
for t in tools:
    pre, files = impl_files_for(t)
    text = "\n".join(file_text[f] for f in files)
    radio, passive = t["radio"], (t["passive"] == "true")
    does_tx = has_any(text, ACTIVE_WIFI)
    does_cap = has_any(text, PASSIVE_WIFI)
    does_ble = has_any(text, BLE_PRIMS)
    does_ingest = has_any(text, INGEST)
    does_effect = has_any(text, NONRADIO_EFFECT)
    kind = "stub"
    if does_tx:
        kind = "transmit"
    elif does_cap:
        kind = "capture"
    elif does_ble:
        kind = "ble"
    elif does_ingest:
        kind = "analyze"
    elif does_effect:
        kind = "effect"
    cat, ok, why = "", True, ""
    # Tier A — structural wiring (all tools): callable + resolves to a real impl.
    if not t["syms"]:
        cat, ok, why = "STUB", False, "no non-null function pointers (dead registration)"
    elif not files:
        cat, ok, why = "UNRESOLVED", False, f"no implementation file for prefix '{pre}'"
    # Tier B — capability (radio tools only): impl must call the primitive its
    # (radio, passive) declaration implies.
    elif radio == "1" and not passive and not does_tx:
        cat, ok, why = (
            "MISLABEL",
            False,
            "declared active WiFi (radio=1, passive=false) but impl never "
            "transmits/raises AP — it is a passive detector",
        )
    elif radio == "1" and passive and not (does_cap or does_ingest):
        cat, ok, why = (
            "DEAD-SNIFF",
            False,
            "passive WiFi tool neither installs capture nor ingests frames",
        )
    elif radio == "2" and not does_ble:
        cat, ok, why = "MISLABEL", False, "declared BLE (radio=2) but impl has no BLE primitive"
    rows.append(
        (
            t["slug"],
            f"r{radio}",
            "P" if passive else "A",
            kind,
            "OK" if ok else cat,
            ",".join(sorted(os.path.basename(f) for f in files))[:40],
        )
    )
    if not ok:
        violations.append(
            (t["slug"], radio, passive, pre, cat, why, kind,
             sorted(os.path.basename(f) for f in files))
        )

print(f"\n{'slug':22} {'rad':4} {'P/A':3} {'need':20} {'res':5} files")
for r in rows:
    print(f"{r[0]:22} {r[1]:4} {r[2]:3} {r[3]:20} {r[4]:5} {r[5]}")

# ---- 4. wiring manifest — load-bearing route entrypoints must stay registered ----
# A module can be fully implemented and still be unreachable if its *_routes()
# entrypoint is never called. The signed OTA updater shipped exactly that way:
# complete download/verify/flash code, HTTP handlers defined, but ota_routes()
# was never called from setup(), so /api/ota/* was never mounted. Unit tests
# and the boot smoke test can't see that — only a check that the call exists
# can. These services are reachable features; losing the call is a regression.
main_txt = read(os.path.join(SRC, "main.cpp"))
REQUIRED_WIRING = [
    "ota_routes",  # signed over-the-air firmware updates
    "safety_routes",
    "diag_routes",
    "pcapmgr_routes",
    "dashboard_routes",
    "system_routes",
    "nm_routes",  # live network map data (/api/nm/*)
    "wutopo_routes",  # live topology view (/topology)
]
wiring_missing = [
    name
    for name in REQUIRED_WIRING
    if not re.search(r"\b" + re.escape(name) + r"\s*\(\s*\)\s*;", main_txt)
]

print(f"\nwiring manifest: {len(REQUIRED_WIRING) - len(wiring_missing)}/{len(REQUIRED_WIRING)} "
      f"required route entrypoints wired in main.cpp")
for name in wiring_missing:
    print(f"  [UNWIRED] {name}() is defined but never called from main.cpp — endpoints unreachable")

print(f"\n=== {len(violations)} capability violations, {len(wiring_missing)} wiring violations ===")
for v in violations:
    print(f"  [{v[4]}] {v[0]} (radio={v[1]} passive={v[2]} kind={v[6]}): {v[5]}  files={v[7]}")
sys.exit(1 if (violations or wiring_missing) else 0)
