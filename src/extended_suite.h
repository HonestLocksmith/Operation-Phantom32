#pragma once
// Extended tool suite: advanced 802.11ax/6E/7 + WPA3/OWE/DPP tools and recon/
// profiler modules. PSRAM-gated (does not fit the non-PSRAM LITE flash budget).
#if !defined(PHANTOM32_LITE) && !defined(PHANTOM32_NATIVE_TEST)
#include "addba_inject.h"
#include "airtime_profiler.h"
#include "anqp_flood.h"
#include "ap_cloner.h"
#include "automation.h"
#include "ax_caps.h"
#include "beacon_flooder.h"
#include "beacon_spoofer.h"
#include "bss_color_inject.h"
#include "cf_end_inject.h"
#include "channel_hopper.h"
#include "cert_scanner.h"
#include "csi_profiler.h"
#include "data_exporter.h"
#include "dpp_probe.h"
#include "fils_scan.h"
#include "freq_scanner.h"
#include "ftm_probe.h"
#include "gas_attack.h"
#include "hs20_scan.h"
#include "jamming_detector.h"
#include "karma_attack.h"
#include "llc_analyzer.h"
#include "mfp_auditor.h"
#include "mlo_scan.h"
#include "mu_bar_flood.h"
#include "mu_edca_profiler.h"
#include "nai_realm_scan.h"
#include "ndp_spoof.h"
#include "owe_attack.h"
#include "pcap_live.h"
#include "pmkid_extractor.h"
#include "pmksa_tracker.h"
#include "probe_fuzzer.h"
#include "ps_poll_flood.h"
#include "qos_profiler.h"
#include "rf_monitor.h"
#include "roam_trigger.h"
#include "sa_query_tester.h"
#include "scan_scheduler.h"
#include "spatial_reuse.h"
#include "token_exhaust.h"
#include "twt_attack.h"
#include "txop_tracker.h"
#include "vlan_tracker.h"
#include "watchdog_monitor.h"
#include "webui_capture.h"
// Previously-orphaned modules (never #included); wired in here, PSRAM-only.
#include "modules/recon/skimmer_detector.h"
#include "modules/recon/tracker_scanner.h"
#include "modules/wifi/rickroll.h"

// ── CLI/menu adapters ──────────────────────────────────────────────────────
// tool_start() expects a bool(const String&) entry point and refuses passive
// tools, so these thin wrappers adapt each module's native start/stop (a void
// entry point, or a "running"/"monitoring" flag) to that signature. They do
// exactly what the module's HTTP /start and /stop routes already do — no
// exclusive radio is taken (radio=0 at registration, so WiFi is not suspended),
// mirroring the web behaviour so CLI/menu and HTTP control are identical.

// Modules whose /start and /stop toggle a single state flag.
#define EXT_FLAG_TOOL(fn, gv, field)              \
  inline bool fn##_climux_start(const String &) { \
    gv.field = true;                              \
    return true;                                  \
  }                                               \
  inline void fn##_climux_stop() {                \
    gv.field = false;                             \
  }
EXT_FLAG_TOOL(apt, g_apt, running)
EXT_FLAG_TOOL(axc, g_axc, running)
EXT_FLAG_TOOL(csi, g_csi, running)
EXT_FLAG_TOOL(fils, g_fils, running)
EXT_FLAG_TOOL(hs20, g_hs, running)
EXT_FLAG_TOOL(jd, g_jd, monitoring)
EXT_FLAG_TOOL(llc, g_llc, running)
EXT_FLAG_TOOL(mfpa, g_mfpa, running)
EXT_FLAG_TOOL(mlo, g_mlo, running)
EXT_FLAG_TOOL(muep, g_muep, running)
EXT_FLAG_TOOL(nrs, g_nrs, running)
EXT_FLAG_TOOL(pst, g_pst, running)
EXT_FLAG_TOOL(qp, g_qp, running)
EXT_FLAG_TOOL(sr, g_sr, running)
EXT_FLAG_TOOL(txop, g_txop, running)
EXT_FLAG_TOOL(vt, g_vt, running)
EXT_FLAG_TOOL(ftm, g_ftm, running)
#undef EXT_FLAG_TOOL

// Modules that already expose a void start()/stop(); wrap start() to bool.
// (stop() is used directly at registration.)
#define EXT_FN_TOOL(fn)                           \
  inline bool fn##_climux_start(const String &) { \
    fn##_start();                                 \
    return true;                                  \
  }
EXT_FN_TOOL(cs)
EXT_FN_TOOL(fsc)
EXT_FN_TOOL(pmk)
EXT_FN_TOOL(sched)
EXT_FN_TOOL(wdg)
EXT_FN_TOOL(auto)
EXT_FN_TOOL(bsp)
#undef EXT_FN_TOOL

// Modules whose start() takes parameters: use the same defaults the HTTP
// /start routes apply when no query args are supplied.
inline bool bfl_climux_start(const String &) {
  bfl_start(BFL_MODE_LIST, 50);
  return true;
}
inline bool chop_climux_start(const String &) {
  chop_start(CHOP_SEQ, 200);
  return true;
}
inline bool ka_climux_start(const String &) {
  ka_start(KA_MODE_KARMA, 6);
  return true;
}
inline bool pfz_climux_start(const String &) {
  pfz_start(PFZ_MODE_SSID_MUTATION, 100);
  return true;
}
inline bool rfm_climux_start(const String &) {
  rfm_start(0, true, RFM_DWELL_MS_DEFAULT);
  return true;
}

// pcap_live's start() already returns bool; just adapt the argument.
inline bool pcl_climux_start(const String &) {
  return pcl_start();
}

// Registered in g_tools[] -> reachable from the CLI, on-device menu, and HTTP.
inline void ext_suite_register_tools() {
  tool_register({"twt_attack", "TWT Attack", "802.11ax TWT teardown abuse.", 1, false, nullptr,
                 nullptr, twt_routes, twt_start, twt_stop});
  tool_register({"mu_bar", "MU-BAR Flood", "802.11ax MU-BAR trigger flood.", 1, false, nullptr,
                 nullptr, mbar_routes, mbar_start, mbar_stop});
  tool_register({"owe_attack", "OWE Attack", "Opportunistic Wireless Encryption attack.", 1, false,
                 nullptr, nullptr, owa_routes, owa_start, owa_stop});
  tool_register({"dpp_probe", "DPP Probe", "Wi-Fi Easy Connect (DPP) probe.", 1, false, nullptr,
                 nullptr, dpp_routes, dpp_start, dpp_stop});
  tool_register({"sa_query", "SA Query", "802.11w SA Query tester.", 1, false, nullptr, nullptr,
                 saq_routes, saq_start, saq_stop});
  tool_register({"bss_color", "BSS Color", "802.11ax BSS color injection.", 1, false, nullptr,
                 nullptr, bci_routes, bci_start, bci_stop});
  tool_register({"ndp_spoof", "NDP Spoof", "802.11ax NDP announcement spoof.", 1, false, nullptr,
                 nullptr, ndps_routes, ndps_start, ndps_stop});
  tool_register({"ps_poll", "PS-Poll Flood", "Power-save PS-Poll flood.", 1, false, nullptr,
                 nullptr, ppf_routes, ppf_start, ppf_stop});
  tool_register({"roam_trigger", "Roam Trigger", "BSS transition roam trigger.", 1, false, nullptr,
                 nullptr, rt_routes, rt_start, rt_stop});
  tool_register({"token_exhaust", "Token Exhaust", "SAE anti-clogging token exhaustion.", 1, false,
                 nullptr, nullptr, te_routes, te_start, te_stop});
  tool_register({"gas_attack", "GAS Attack", "GAS/ANQP comeback attack.", 1, false, nullptr,
                 nullptr, ga_routes, ga_start, ga_stop});
  tool_register({"addba", "ADDBA Inject", "Block-ack ADDBA injection.", 1, false, nullptr, nullptr,
                 aba_routes, aba_start, aba_stop});
  tool_register({"cf_end", "CF-End Inject", "CF-End frame injection.", 1, false, nullptr, nullptr,
                 cfe_routes, cfe_start, cfe_stop});
  tool_register({"anqp_flood", "ANQP Flood", "ANQP query flood.", 1, false, nullptr, nullptr,
                 aqf_routes, aqf_start, aqf_stop});

  // Recon / profiler / monitor modules — flag-toggle start/stop. radio=0: like
  // their HTTP routes they run alongside the shared sniffer (no WiFi suspend).
  tool_register({"apt", "Airtime Profiler", "802.11 airtime utilization profiler.", 0, false,
                 nullptr, nullptr, apt_routes, apt_climux_start, apt_climux_stop});
  tool_register({"axc", "AX Capabilities", "802.11ax HE capability scanner.", 0, false, nullptr,
                 nullptr, axc_routes, axc_climux_start, axc_climux_stop});
  tool_register({"csi", "CSI Profiler", "Channel-state-information profiler.", 0, false, nullptr,
                 nullptr, csi_routes, csi_climux_start, csi_climux_stop});
  tool_register({"fils", "FILS Scan", "802.11ai fast-initial-link scan.", 0, false, nullptr,
                 nullptr, fils_routes, fils_climux_start, fils_climux_stop});
  tool_register({"hs20", "Hotspot 2.0", "Passpoint/HS2.0 network scan.", 0, false, nullptr, nullptr,
                 hs20_routes, hs20_climux_start, hs20_climux_stop});
  tool_register({"jd", "Jamming Detector", "RF jamming / deauth-storm detector.", 0, false, nullptr,
                 nullptr, jd_routes, jd_climux_start, jd_climux_stop});
  tool_register({"llc", "LLC Analyzer", "802.2 LLC/SNAP frame analyzer.", 0, false, nullptr,
                 nullptr, llc_routes, llc_climux_start, llc_climux_stop});
  tool_register({"mfpa", "MFP Auditor", "802.11w management-frame-protection audit.", 0, false,
                 nullptr, nullptr, mfpa_routes, mfpa_climux_start, mfpa_climux_stop});
  tool_register({"mlo", "MLO Scan", "802.11be multi-link operation scan.", 0, false, nullptr,
                 nullptr, mlo_routes, mlo_climux_start, mlo_climux_stop});
  tool_register({"muep", "MU-EDCA Profiler", "802.11ax MU-EDCA parameter profiler.", 0, false,
                 nullptr, nullptr, muep_routes, muep_climux_start, muep_climux_stop});
  tool_register({"nrs", "NAI Realm Scan", "Hotspot 2.0 NAI realm scan.", 0, false, nullptr, nullptr,
                 nrs_routes, nrs_climux_start, nrs_climux_stop});
  tool_register({"pst", "PMKSA Tracker", "PMKSA caching tracker.", 0, false, nullptr, nullptr,
                 pst_routes, pst_climux_start, pst_climux_stop});
  tool_register({"qp", "QoS Profiler", "802.11e QoS/WMM profiler.", 0, false, nullptr, nullptr,
                 qp_routes, qp_climux_start, qp_climux_stop});
  tool_register({"sr", "Spatial Reuse", "802.11ax spatial-reuse monitor.", 0, false, nullptr,
                 nullptr, sr_routes, sr_climux_start, sr_climux_stop});
  tool_register({"txop", "TXOP Tracker", "802.11 TXOP duration tracker.", 0, false, nullptr,
                 nullptr, txop_routes, txop_climux_start, txop_climux_stop});
  tool_register({"vt", "VLAN Tracker", "802.1Q VLAN tag tracker.", 0, false, nullptr, nullptr,
                 vt_routes, vt_climux_start, vt_climux_stop});
  tool_register({"ftm", "FTM Probe", "802.11mc fine-timing-measurement probe.", 0, false, nullptr,
                 nullptr, ftm_routes, ftm_climux_start, ftm_climux_stop});

  // Modules with a native start()/stop() (stop used directly).
  tool_register({"cs", "Cert Scanner", "TLS certificate scanner.", 0, false, nullptr, nullptr,
                 cs_routes, cs_climux_start, cs_stop});
  tool_register({"fsc", "Freq Scanner", "Wideband frequency/AP scanner.", 0, false, nullptr,
                 nullptr, fsc_routes, fsc_climux_start, fsc_stop});
  tool_register({"ka", "KARMA (adv)", "Advanced KARMA probe-response attack.", 0, false, nullptr,
                 nullptr, ka_routes, ka_climux_start, ka_stop});
  tool_register({"pmk", "PMKID (adv)", "Advanced PMKID extractor.", 0, false, nullptr, nullptr,
                 pmk_routes, pmk_climux_start, pmk_stop});
  tool_register({"pfz", "Probe Fuzzer", "Probe-request field fuzzer.", 0, false, nullptr, nullptr,
                 pfz_routes, pfz_climux_start, pfz_stop});
  tool_register({"rfm", "RF Monitor", "RF spectrum / channel monitor.", 0, false, nullptr, nullptr,
                 rfm_routes, rfm_climux_start, rfm_stop});
  tool_register({"sched", "Scan Scheduler", "Timed scan scheduler.", 0, false, nullptr, nullptr,
                 sched_routes, sched_climux_start, sched_stop});
  tool_register({"wdg", "Watchdog", "System health/resource watchdog.", 0, false, nullptr, nullptr,
                 wdg_routes, wdg_climux_start, wdg_stop});
  tool_register({"auto", "Automation", "Event-driven automation engine.", 0, false, nullptr,
                 nullptr, auto_routes, auto_climux_start, auto_stop});
  tool_register({"bfl", "Beacon Flooder", "High-rate beacon flooder.", 0, false, nullptr, nullptr,
                 bfl_routes, bfl_climux_start, bfl_stop});
  tool_register({"bsp", "Beacon Spoofer", "Targeted beacon spoofer.", 0, false, nullptr, nullptr,
                 bsp_routes, bsp_climux_start, bsp_stop});
  tool_register({"chop", "Channel Hopper", "Standalone channel hopper.", 0, false, nullptr, nullptr,
                 chop_routes, chop_climux_start, chop_stop});
  tool_register({"pcl", "PCAP Live", "Live packet-capture ring.", 0, false, nullptr, nullptr,
                 pcl_routes, pcl_climux_start, pcl_stop});

  // Previously-orphaned modules, now live on PSRAM boards (native bool start()).
  tool_register({"skimmer_detector", "Skimmer Detector", "BLE card-skimmer detector.", 0, false,
                 nullptr, nullptr, sd_routes, sd_start, sd_stop});
  tool_register({"tracker_scanner", "Tracker Scanner", "BLE tracker (AirTag/Tile) scanner.", 0,
                 false, nullptr, nullptr, ts_routes, ts_start, ts_stop});
  tool_register({"rickroll", "Rickroll", "Rickroll beacon-SSID spam.", 0, false, nullptr, nullptr,
                 rr_routes, rr_start, rr_stop});
}

// Web-UI-only modules. The other 30 modules are registered in g_tools[] above,
// so the g_tools route loop calls their routes() — they must NOT be repeated
// here or their endpoints would be registered twice. These three stay here:
// ap_cloner and data_exporter take parameters a bare CLI "start <slug>" can't
// supply, and webui_capture is a dashboard page, not a start/stop tool.
inline void ext_suite_register_routes() {
  apc_routes();
  dexp_routes();
  wucap_routes();
}
#endif  // !PHANTOM32_LITE && !PHANTOM32_NATIVE_TEST
