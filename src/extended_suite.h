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
}

// Route-only modules: HTTP + web-UI reachable (CLI registration pending a
// refactor to expose named start/stop entry points).
inline void ext_suite_register_routes() {
  apt_routes();
  apc_routes();
  auto_routes();
  axc_routes();
  bfl_routes();
  bsp_routes();
  chop_routes();
  cs_routes();
  csi_routes();
  dexp_routes();
  fils_routes();
  fsc_routes();
  ftm_routes();
  hs20_routes();
  jd_routes();
  ka_routes();
  llc_routes();
  mfpa_routes();
  mlo_routes();
  muep_routes();
  nrs_routes();
  pcl_routes();
  pmk_routes();
  pst_routes();
  pfz_routes();
  qp_routes();
  rfm_routes();
  sched_routes();
  sr_routes();
  txop_routes();
  vt_routes();
  wdg_routes();
  wucap_routes();
}
#endif  // !PHANTOM32_LITE && !PHANTOM32_NATIVE_TEST
