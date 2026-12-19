// test_probe_flood_real.cpp — exercises the REAL probe_flood module logic.
//
// Unlike the mirror suites, this pulls in the actual extracted translation unit
// (src/modules/wifi/probe_flood.cpp) compiled against the native HAL shim
// (test/native_hal), so the deployed detection + serialization code is what
// runs — closing the "mirror != real code" gap for this tool's logic layer.
// Radio transmission/capture remains the HIL harness's job.
#include <unity.h>

#include "../../src/modules/wifi/probe_flood.cpp"  // the module under test

// Satisfy the module's `extern WebServer server;` and frames.h's `extern g_seq`.
WebServer server;
uint16_t g_seq = 0;

void setUp() {
  memset(&g_pfl, 0, sizeof(g_pfl));
  __set_millis(1000);
}
void tearDown() {}

// pfl_ingest must split wildcard (empty SSID / PNL scan) from directed probes
// and track the per-client SSID target list.
void test_ingest_classifies_wildcard_and_directed() {
  uint8_t mac[6] = {0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03};
  pfl_ingest(mac, "", -40);         // wildcard
  pfl_ingest(mac, "HomeNet", -50);  // directed

  TEST_ASSERT_EQUAL(1, g_pfl.count);
  PflClient *c = pfl_find(mac);
  TEST_ASSERT_NOT_NULL(c);
  TEST_ASSERT_EQUAL_UINT32(1, c->wildcard_probes);
  TEST_ASSERT_EQUAL_UINT32(1, c->directed_probes);
  TEST_ASSERT_EQUAL_UINT32(2, c->total_probes);
  TEST_ASSERT_EQUAL(1, c->target_count);
}

// The per-client target list must cap at PFL_MAX_TARGETS and not overflow.
void test_target_list_caps() {
  uint8_t mac[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
  for (int i = 0; i < PFL_MAX_TARGETS + 8; i++) {
    char ssid[24];
    snprintf(ssid, sizeof(ssid), "net-%d", i);
    pfl_ingest(mac, ssid, -40);
  }
  PflClient *c = pfl_find(mac);
  TEST_ASSERT_NOT_NULL(c);
  TEST_ASSERT_EQUAL(PFL_MAX_TARGETS, c->target_count);
}

// Sustained high probe rate must latch flood_active, then clear once the
// windowed rate falls back below threshold.
void test_flood_detection_triggers_and_clears() {
  uint8_t mac[6] = {0x02, 0x02, 0x02, 0x02, 0x02, 0x02};
  __set_millis(1000);
  for (int i = 0; i < 250; i++)
    pfl_ingest(mac, "x", -40);  // 250 probes inside second t=1
  __set_millis(2000);
  pfl_ingest(mac, "x", -40);  // tick flushes the burst into the histogram

  PflClient *c = pfl_find(mac);
  TEST_ASSERT_NOT_NULL(c);
  TEST_ASSERT_TRUE(c->flood_active);  // rate 250/30 >= PFL_FLOOD_THRESH

  // Advance past the full history window with no load; rate must decay to 0.
  __set_millis(2000 + (PFL_HIST_LEN + 2) * 1000UL);
  pfl_ingest(mac, "x", -40);
  TEST_ASSERT_FALSE(c->flood_active);
}

// pfl_json_all must emit the summary fields and escape SSID quotes/backslashes.
void test_json_serialization_and_escaping() {
  uint8_t mac[6] = {0x03, 0x03, 0x03, 0x03, 0x03, 0x03};
  pfl_ingest(mac, "a\"b", -55);  // SSID containing a double-quote
  String j = pfl_json_all();
  TEST_ASSERT_TRUE(j.indexOf_has("\"count\":1"));
  TEST_ASSERT_TRUE(j.indexOf_has("\"total_probes\":1"));
  TEST_ASSERT_TRUE(j.indexOf_has("a\\\"b"));  // quote escaped in output
}

// --- Active flooder (offensive) --------------------------------------------
// The TX task body (pfl_tx_run) needs real radio hardware; natively xTaskCreate
// is a no-op, so these exercise the deployed start/stop lifecycle + the frame
// builder deterministically, without transmitting. (Radio emission = HIL job.)

// f_probeReq must produce a type/subtype 0x40 (probe request) management frame
// with the SSID + rates IEs appended after the 24-byte header.
void test_probereq_frame_shape() {
  uint8_t f[128];
  uint8_t src[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
  size_t n = f_probeReq(f, src, "TestNet");
  TEST_ASSERT_EQUAL_UINT8(0x40, f[0]);   // FC: mgmt / probe request
  TEST_ASSERT_TRUE(n > 24);              // header + at least one IE
  TEST_ASSERT_EQUAL_UINT8(0x00, f[24]);  // first IE id = SSID (0)
  TEST_ASSERT_EQUAL_UINT8(7, f[25]);     // SSID length "TestNet" = 7
}

// pfl_start arms the flood; a second start while running is refused (busy);
// pfl_stop clears the running flag so a fresh start succeeds again.
void test_flood_start_stop_lifecycle() {
  pfl_tx_running = false;
  TEST_ASSERT_TRUE(pfl_start(String("channel=6")));
  TEST_ASSERT_TRUE(pfl_tx_running);
  TEST_ASSERT_FALSE(pfl_start(String("")));  // already running -> busy
  pfl_stop();
  TEST_ASSERT_FALSE(pfl_tx_running);
  TEST_ASSERT_TRUE(pfl_start(String("")));  // restartable after stop
  pfl_stop();
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_ingest_classifies_wildcard_and_directed);
  RUN_TEST(test_target_list_caps);
  RUN_TEST(test_flood_detection_triggers_and_clears);
  RUN_TEST(test_json_serialization_and_escaping);
  RUN_TEST(test_probereq_frame_shape);
  RUN_TEST(test_flood_start_stop_lifecycle);
  return UNITY_END();
}
