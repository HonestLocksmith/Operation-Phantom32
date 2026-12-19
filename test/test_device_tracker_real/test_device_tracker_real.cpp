// test_device_tracker_real.cpp — exercises the REAL device_tracker logic.
//
// Pulls in the actual extracted TU (src/modules/recon/device_tracker.cpp)
// compiled against the native HAL shim, so the deployed presence/probe/alert
// bookkeeping runs — not a mirror. Raw 802.11 capture (dt_rx) is HIL's job;
// here we drive the parsed-input functions the sniffer feeds.
#include <unity.h>

#include "../../src/modules/recon/device_tracker.cpp"  // module under test

WebServer server;  // satisfies the module's `extern WebServer server;`

// The shared promiscuous callback lives in aegis.h (not compiled here); the
// module only installs it as a sniffer callback, which the logic tests never
// invoke, so a stub satisfies the linker.
void aegisSniff(void *, wifi_promiscuous_pkt_type_t) {}

static const uint8_t MAC_A[6] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5};
static const uint8_t MAC_B[6] = {0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5};

void setUp() {
  memset(g_dt_devs, 0, sizeof(DtDevice) * DT_MAX_DEVICES);
  memset(g_dt_alerts, 0, sizeof(DtAlert) * DT_MAX_ALERTS);
  g_dt_dev_count = 0;
  g_dt_alert_count = 0;
  g_dt_alert_head = 0;
  __set_millis(1000);
}
void tearDown() {}

// First sighting adds a device; repeat sightings of the same MAC update it in
// place; a new MAC adds another.
void test_find_or_add_dedupes_by_mac() {
  DtDevice *d = dt_find_or_add(MAC_A, -42, /*is_probe=*/false);
  TEST_ASSERT_NOT_NULL(d);
  TEST_ASSERT_EQUAL(1, g_dt_dev_count);
  TEST_ASSERT_TRUE(d->present);
  TEST_ASSERT_EQUAL_INT8(-42, d->rssi_last);

  DtDevice *again = dt_find_or_add(MAC_A, -30, false);
  TEST_ASSERT_EQUAL(1, g_dt_dev_count);  // same device, not a new row
  TEST_ASSERT_EQUAL_INT8(-30, again->rssi_last);

  dt_find_or_add(MAC_B, -55, false);
  TEST_ASSERT_EQUAL(2, g_dt_dev_count);
}

// Probe-SSID list must dedupe and cap at DT_MAX_PROBES.
void test_probe_list_dedupes_and_caps() {
  DtDevice *d = dt_find_or_add(MAC_A, -42, true);
  dt_add_probe(d, "CoffeeShop");
  dt_add_probe(d, "CoffeeShop");  // duplicate ignored
  TEST_ASSERT_EQUAL(1, d->probe_count);

  for (int i = 0; i < DT_MAX_PROBES + 5; i++) {
    char s[24];
    snprintf(s, sizeof(s), "net-%d", i);
    dt_add_probe(d, s);
  }
  TEST_ASSERT_EQUAL(DT_MAX_PROBES, d->probe_count);
  dt_add_probe(d, "");  // empty SSID must be ignored
  TEST_ASSERT_EQUAL(DT_MAX_PROBES, d->probe_count);
}

// Alert ring must count and wrap without overflowing DT_MAX_ALERTS.
void test_alert_ring_wraps() {
  for (int i = 0; i < DT_MAX_ALERTS + 3; i++)
    dt_add_alert(MAC_A, "Vendor", -40, /*appeared=*/true, (DtDevType)0);
  TEST_ASSERT_EQUAL(DT_MAX_ALERTS, g_dt_alert_count);  // saturates, no overflow
  TEST_ASSERT_TRUE(g_dt_alert_head < DT_MAX_ALERTS);
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_find_or_add_dedupes_by_mac);
  RUN_TEST(test_probe_list_dedupes_and_caps);
  RUN_TEST(test_alert_ring_wraps);
  return UNITY_END();
}
