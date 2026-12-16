// test_csrf.cpp — Unit tests for CSRF token generation, validation, and rotation.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unity.h>

#define AM_TOKEN_LEN 32

static char g_csrf_token[AM_TOKEN_LEN * 2 + 1] = {};

static void gen_token(char *out) {
  static uint32_t seed = 0xCAFEBABE;
  for (int i = 0; i < AM_TOKEN_LEN * 2; i += 2) {
    seed = seed * 1664525u + 1013904223u;
    uint8_t b = (uint8_t)(seed >> 16);
    snprintf(out + i, 3, "%02x", b);
  }
  out[AM_TOKEN_LEN * 2] = '\0';
}

static bool ct_strcmp(const char *a, const char *b) {
  if (!a || !b)
    return false;
  size_t la = strlen(a), lb = strlen(b);
  volatile uint8_t diff = (la != lb) ? 1 : 0;
  size_t lmax = la > lb ? la : lb;
  for (size_t i = 0; i < lmax; i++) {
    uint8_t ca = (i < la) ? (uint8_t)a[i] : 0;
    uint8_t cb = (i < lb) ? (uint8_t)b[i] : 0;
    diff |= (ca ^ cb);
  }
  return diff == 0;
}

static void rotate_csrf() {
  gen_token(g_csrf_token);
}

static bool check_csrf_header(const char *hdr) {
  if (!hdr || strlen(hdr) == 0)
    return false;
  return ct_strcmp(hdr, g_csrf_token);
}

static bool check_csrf_body(const char *body) {
  if (!body)
    return false;
  const char *key = "\"csrf_token\"";
  const char *idx = strstr(body, key);
  if (!idx)
    return false;
  const char *q1 = strchr(idx + strlen(key), '"');
  if (!q1)
    return false;
  const char *q2 = strchr(q1 + 1, '"');
  if (!q2)
    return false;
  size_t len = (size_t)(q2 - q1 - 1);
  char extracted[AM_TOKEN_LEN * 2 + 1] = {};
  if (len > AM_TOKEN_LEN * 2)
    return false;
  memcpy(extracted, q1 + 1, len);
  extracted[len] = '\0';
  return ct_strcmp(extracted, g_csrf_token);
}

// Mirror of am_same_origin_request(): the request's Origin/Referer host must
// match the Host it targets (ports and Referer paths stripped on both sides).
static void strip_after(char *s, char c) {
  char *p = strchr(s, c);
  if (p)
    *p = '\0';
}

static bool same_origin(const char *host_in, const char *origin, const char *referer) {
  if (!host_in)
    return false;
  char host[128];
  snprintf(host, sizeof(host), "%s", host_in);
  strip_after(host, ':');  // strip port
  if (host[0] == '\0')
    return false;
  const char *src = (origin && origin[0]) ? origin : referer;
  if (!src || src[0] == '\0')
    return false;
  const char *sep = strstr(src, "//");
  if (!sep)
    return false;
  char shost[128];
  snprintf(shost, sizeof(shost), "%s", sep + 2);  // strip scheme
  strip_after(shost, '/');                        // strip path (Referer)
  strip_after(shost, ':');                        // strip port
  return shost[0] != '\0' && strcmp(shost, host) == 0;
}

// --- Tests ---

void test_same_origin_matching_origin_accepted() {
  TEST_ASSERT_TRUE(same_origin("192.168.4.1", "http://192.168.4.1", NULL));
}

void test_same_origin_cross_origin_rejected() {
  TEST_ASSERT_FALSE(same_origin("192.168.4.1", "http://evil.com", NULL));
}

void test_same_origin_port_stripped_both_sides() {
  TEST_ASSERT_TRUE(same_origin("192.168.4.1", "http://192.168.4.1:80", NULL));
  TEST_ASSERT_TRUE(same_origin("192.168.4.1:8080", "http://192.168.4.1:8080", NULL));
}

void test_same_origin_referer_with_path_accepted() {
  TEST_ASSERT_TRUE(same_origin("192.168.4.1", NULL, "http://192.168.4.1/dashboard"));
}

void test_same_origin_cross_referer_rejected() {
  TEST_ASSERT_FALSE(same_origin("192.168.4.1", NULL, "http://evil.com/x"));
}

void test_same_origin_suffix_spoof_rejected() {
  // Attacker host that merely contains the device host must not match.
  TEST_ASSERT_FALSE(same_origin("192.168.4.1", "http://192.168.4.1.evil.com", NULL));
}

void test_same_origin_no_headers_rejected() {
  TEST_ASSERT_FALSE(same_origin("192.168.4.1", NULL, NULL));
}

void test_same_origin_empty_host_rejected() {
  TEST_ASSERT_FALSE(same_origin("", "http://192.168.4.1", NULL));
}

void test_same_origin_malformed_origin_rejected() {
  TEST_ASSERT_FALSE(same_origin("192.168.4.1", "http:192.168.4.1", NULL));
}

void test_same_origin_prefers_origin_over_referer() {
  // Origin present and cross-site must be rejected even if Referer is same-site.
  TEST_ASSERT_FALSE(same_origin("192.168.4.1", "http://evil.com", "http://192.168.4.1/x"));
}

void test_csrf_token_generated() {
  rotate_csrf();
  TEST_ASSERT_TRUE(strlen(g_csrf_token) == AM_TOKEN_LEN * 2);
}

void test_csrf_token_is_hex() {
  rotate_csrf();
  for (int i = 0; i < AM_TOKEN_LEN * 2; i++) {
    char c = g_csrf_token[i];
    bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    TEST_ASSERT_TRUE(hex);
  }
}

void test_csrf_rotation_changes_token() {
  rotate_csrf();
  char first[AM_TOKEN_LEN * 2 + 1];
  memcpy(first, g_csrf_token, sizeof(first));
  rotate_csrf();
  TEST_ASSERT_FALSE(ct_strcmp(first, g_csrf_token));
}

void test_csrf_valid_header_accepted() {
  rotate_csrf();
  TEST_ASSERT_TRUE(check_csrf_header(g_csrf_token));
}

void test_csrf_wrong_header_rejected() {
  rotate_csrf();
  TEST_ASSERT_FALSE(
      check_csrf_header("0000000000000000000000000000000000000000000000000000000000000000"));
}

void test_csrf_empty_header_rejected() {
  rotate_csrf();
  TEST_ASSERT_FALSE(check_csrf_header(""));
}

void test_csrf_null_header_rejected() {
  rotate_csrf();
  TEST_ASSERT_FALSE(check_csrf_header(NULL));
}

void test_csrf_old_token_rejected_after_rotation() {
  rotate_csrf();
  char old[AM_TOKEN_LEN * 2 + 1];
  memcpy(old, g_csrf_token, sizeof(old));
  rotate_csrf();
  TEST_ASSERT_FALSE(check_csrf_header(old));
}

void test_csrf_body_extraction_valid() {
  rotate_csrf();
  char body[256];
  snprintf(body, sizeof(body), "{\"csrf_token\":\"%s\",\"password\":\"test\"}", g_csrf_token);
  TEST_ASSERT_TRUE(check_csrf_body(body));
}

void test_csrf_body_wrong_token() {
  rotate_csrf();
  TEST_ASSERT_FALSE(
      check_csrf_body("{\"csrf_token\":\"000000000000000000000000000000000000000000000000000000"
                      "0000000000\"}"));
}

void test_csrf_body_missing_field() {
  rotate_csrf();
  TEST_ASSERT_FALSE(check_csrf_body("{\"password\":\"test\"}"));
}

void test_csrf_body_null() {
  rotate_csrf();
  TEST_ASSERT_FALSE(check_csrf_body(NULL));
}

void test_csrf_body_malformed_no_closing_quote() {
  rotate_csrf();
  TEST_ASSERT_FALSE(check_csrf_body("{\"csrf_token\":\"abc"));
}

void test_csrf_body_empty_value() {
  rotate_csrf();
  TEST_ASSERT_FALSE(check_csrf_body("{\"csrf_token\":\"\"}"));
}

void test_csrf_body_nested_quotes() {
  rotate_csrf();
  char body[256];
  snprintf(body, sizeof(body), "{\"note\":\"has quotes\",\"csrf_token\":\"%s\"}", g_csrf_token);
  TEST_ASSERT_TRUE(check_csrf_body(body));
}

void test_csrf_token_uniqueness_across_many_rotations() {
  char tokens[20][AM_TOKEN_LEN * 2 + 1];
  for (int i = 0; i < 20; i++) {
    rotate_csrf();
    memcpy(tokens[i], g_csrf_token, AM_TOKEN_LEN * 2 + 1);
  }
  for (int i = 0; i < 20; i++) {
    for (int j = i + 1; j < 20; j++) {
      TEST_ASSERT_FALSE(ct_strcmp(tokens[i], tokens[j]));
    }
  }
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_same_origin_matching_origin_accepted);
  RUN_TEST(test_same_origin_cross_origin_rejected);
  RUN_TEST(test_same_origin_port_stripped_both_sides);
  RUN_TEST(test_same_origin_referer_with_path_accepted);
  RUN_TEST(test_same_origin_cross_referer_rejected);
  RUN_TEST(test_same_origin_suffix_spoof_rejected);
  RUN_TEST(test_same_origin_no_headers_rejected);
  RUN_TEST(test_same_origin_empty_host_rejected);
  RUN_TEST(test_same_origin_malformed_origin_rejected);
  RUN_TEST(test_same_origin_prefers_origin_over_referer);
  RUN_TEST(test_csrf_token_generated);
  RUN_TEST(test_csrf_token_is_hex);
  RUN_TEST(test_csrf_rotation_changes_token);
  RUN_TEST(test_csrf_valid_header_accepted);
  RUN_TEST(test_csrf_wrong_header_rejected);
  RUN_TEST(test_csrf_empty_header_rejected);
  RUN_TEST(test_csrf_null_header_rejected);
  RUN_TEST(test_csrf_old_token_rejected_after_rotation);
  RUN_TEST(test_csrf_body_extraction_valid);
  RUN_TEST(test_csrf_body_wrong_token);
  RUN_TEST(test_csrf_body_missing_field);
  RUN_TEST(test_csrf_body_null);
  RUN_TEST(test_csrf_body_malformed_no_closing_quote);
  RUN_TEST(test_csrf_body_empty_value);
  RUN_TEST(test_csrf_body_nested_quotes);
  RUN_TEST(test_csrf_token_uniqueness_across_many_rotations);
  return UNITY_END();
}
