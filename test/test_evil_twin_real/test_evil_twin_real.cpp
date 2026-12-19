// test_evil_twin_real.cpp — exercises the REAL evil_twin credential logic.
//
// Pulls in the actual extracted TU (src/modules/wifi/evil_twin.cpp) compiled
// against the native HAL shim, so the deployed credential-capture/logging code
// runs — not a mirror. Actually standing up the AP + portal is HIL's job.
#include <unity.h>

#include "../../src/modules/wifi/evil_twin.cpp"  // module under test

WebServer server;  // satisfies the module's `extern WebServer server;`
WiFiShim WiFi;     // satisfies the module's `extern WiFiShim WiFi;`

static const uint8_t MAC[6] = {0xC0, 0xFF, 0xEE, 0x00, 0x00, 0x01};

void setUp() {
  memset(&g_et, 0, sizeof(g_et));
  __set_millis(1000);
}
void tearDown() {}

// A captured credential is stored, counted, and mirrored into stats/log.
void test_save_cred_stores_and_counts() {
  bool ok = et_save_cred(MAC, "victim", "hunter2", "/login");
  TEST_ASSERT_TRUE(ok);
  TEST_ASSERT_EQUAL(1, g_et.cred_count);
  TEST_ASSERT_EQUAL_STRING("victim", g_et.creds[0].username);
  TEST_ASSERT_EQUAL_STRING("hunter2", g_et.creds[0].password);
  TEST_ASSERT_EQUAL_UINT32(1, g_et.stats.creds_captured);
  TEST_ASSERT_TRUE(g_et.log_count >= 1);  // capture is logged
}

// Storage is bounded: once ET_MAX_CREDS is reached, further saves are refused
// rather than overflowing the buffer.
void test_cred_capacity_is_bounded() {
  for (int i = 0; i < ET_MAX_CREDS; i++)
    TEST_ASSERT_TRUE(et_save_cred(MAC, "u", "p", "/"));
  TEST_ASSERT_EQUAL(ET_MAX_CREDS, g_et.cred_count);
  TEST_ASSERT_FALSE(et_save_cred(MAC, "overflow", "x", "/"));  // refused
  TEST_ASSERT_EQUAL(ET_MAX_CREDS, g_et.cred_count);            // unchanged
}

// The creds JSON must surface a captured username.
void test_creds_json_contains_capture() {
  et_save_cred(MAC, "alice", "s3cret", "/portal");
  String j = et_creds_json();
  TEST_ASSERT_TRUE(j.indexOf_has("alice"));
}

int main(int, char **) {
  UNITY_BEGIN();
  RUN_TEST(test_save_cred_stores_and_counts);
  RUN_TEST(test_cred_capacity_is_bounded);
  RUN_TEST(test_creds_json_contains_capture);
  return UNITY_END();
}
