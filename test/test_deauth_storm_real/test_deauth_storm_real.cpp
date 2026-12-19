// test_deauth_storm_real.cpp — exercises the REAL deauth_storm module logic.
//
// Pulls in the actual extracted TU (src/modules/wifi/deauth_storm.cpp) compiled
// against the native HAL shim, so the deployed deauth/disassoc storm-detection
// code runs — not a mirror. Radio capture of the frames is the HIL harness.
#include <unity.h>

#include "../../src/modules/wifi/deauth_storm.cpp"  // module under test

WebServer server;    // satisfies the module's `extern WebServer server;`
uint16_t g_seq = 0;  // satisfies frames.h's `extern uint16_t g_seq;`

static const uint8_t AP[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
static const uint8_t CLIENT[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
static const uint8_t BROADCAST[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

void setUp() {
  memset(&g_das, 0, sizeof(g_das));
  __set_millis(1000);
}
void tearDown() {}

// Deauth and disassoc frames must be counted into separate tallies.
void test_deauth_vs_disassoc_counting() {
  das_ingest(AP, CLIENT, "Net", 6, -40, 7, /*disassoc=*/false, /*broadcast=*/false);
  das_ingest(AP, CLIENT, "Net", 6, -40, 7, /*disassoc=*/true, /*broadcast=*/false);

  TEST_ASSERT_EQUAL(1, g_das.ap_count);
  DasAP *a = das_find_ap(AP);
  TEST_ASSERT_NOT_NULL(a);
  TEST_ASSERT_EQUAL_UINT32(1, a->total_deauths);
  TEST_ASSERT_EQUAL_UINT32(1, a->total_disassoc);
}

// Broadcast frames count toward broadcast_deauths and create no client record;
// unicast frames create a client record with the right tally.
void test_broadcast_vs_unicast_client_tracking() {
  das_ingest(AP, BROADCAST, "Net", 6, -40, 7, false, /*broadcast=*/true);
  TEST_ASSERT_EQUAL(0, g_das.cli_count);
  DasAP *a = das_find_ap(AP);
  TEST_ASSERT_NOT_NULL(a);
  TEST_ASSERT_EQUAL_UINT32(1, a->broadcast_deauths);

  das_ingest(AP, CLIENT, "Net", 6, -40, 7, false, /*broadcast=*/false);
  TEST_ASSERT_EQUAL(1, g_das.cli_count);
  DasClient *c = das_find_client(CLIENT);
  TEST_ASSERT_NOT_NULL(c);
  TEST_ASSERT_EQUAL_UINT32(1, c->deauth_count);
}

// A burst of frames in one second must latch storm_active, then clear once the
// windowed rate decays below threshold.
void test_storm_detection_triggers_and_clears() {
  __set_millis(1000);
  for (int i = 0; i < 2000; i++)
    das_ingest(AP, BROADCAST, "Net", 6, -40, 7, false, true);
  __set_millis(2000);
  das_ingest(AP, BROADCAST, "Net", 6, -40, 7, false, true);  // flush burst

  DasAP *a = das_find_ap(AP);
  TEST_ASSERT_NOT_NULL(a);
  TEST_ASSERT_TRUE(a->storm_active);

  __set_millis(2000 + 64 * 1000UL);  // past any reasonable history window
  das_ingest(AP, BROADCAST, "Net", 6, -40, 7, false, true);
  TEST_ASSERT_FALSE(a->storm_active);
}

// das_json_all must emit the summary counters.
void test_json_summary_fields() {
  das_ingest(AP, CLIENT, "Net", 6, -40, 7, false, false);
  String j = das_json_all();
  TEST_ASSERT_TRUE(j.indexOf_has("\"ap_count\":1"));
  TEST_ASSERT_TRUE(j.indexOf_has("\"total_events\":1"));
}

// --- Active multi-vector storm (offensive) ---------------------------------
// The TX task body needs real radio; natively xTaskCreate is a no-op, so these
// exercise the deployed start/stop lifecycle, the MAC query parser, and the
// frame builders deterministically, without transmitting. (Emission = HIL job.)

// f_deauth / f_disassoc must produce 26-byte management frames carrying the
// requested 802.11 reason code in the fixed body.
void test_storm_frame_builders() {
  uint8_t f[64];
  size_t n = f_deauth(f, CLIENT, AP, 7);
  TEST_ASSERT_EQUAL_UINT(26, n);
  TEST_ASSERT_EQUAL_UINT8(0xC0, f[0]);  // FC: deauth
  TEST_ASSERT_EQUAL_UINT8(7, f[24]);    // reason code
  n = f_disassoc(f, CLIENT, AP, 1);
  TEST_ASSERT_EQUAL_UINT(26, n);
  TEST_ASSERT_EQUAL_UINT8(0xA0, f[0]);  // FC: disassoc
  TEST_ASSERT_EQUAL_UINT8(1, f[24]);    // reason code
}

// das_start parses a bssid= MAC from the query into the target and arms the
// storm; a second start while running is refused; das_stop clears the flag.
void test_storm_start_parses_and_locks() {
  das_tx_running = false;
  TEST_ASSERT_TRUE(das_start(String("bssid=de:ad:be:ef:00:01&channel=6")));
  TEST_ASSERT_TRUE(das_tx_running);
  TEST_ASSERT_EQUAL_UINT8(0xDE, das_bssid[0]);  // parsed from query
  TEST_ASSERT_EQUAL_UINT8(0x01, das_bssid[5]);
  TEST_ASSERT_FALSE(das_start(String("")));  // already running -> busy
  das_stop();
  TEST_ASSERT_FALSE(das_tx_running);
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_deauth_vs_disassoc_counting);
  RUN_TEST(test_broadcast_vs_unicast_client_tracking);
  RUN_TEST(test_storm_detection_triggers_and_clears);
  RUN_TEST(test_json_summary_fields);
  RUN_TEST(test_storm_frame_builders);
  RUN_TEST(test_storm_start_parses_and_locks);
  return UNITY_END();
}
