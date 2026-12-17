#pragma once
// auth_manager.h — HTTP authentication and session management for Phantom32.
//
// Security model:
//   - Per-device random 12-char alphanumeric dashboard password generated on
//     first boot, stored as PBKDF2-HMAC-SHA256 (100000 iterations, random 128-bit
//     salt) in NVS. Plaintext shown once on serial; never stored.
//   - Per-device random 12-char AP WiFi password generated on first boot and
//     stored in NVS. Different from the dashboard password.
//   - Session tokens: 32-byte random tokens issued at /login.
//     Clients send them via Cookie: phantom32_token=<token> or
//     Authorization: Bearer <token> header. NOT accepted as ?token= query param.
//     Tokens expire after AM_SESSION_TTL_S.
//   - All HTTP routes except /login and /health are gated by auth_check().
//   - API key: a separate long-lived key for scripted/automated access,
//     sent via X-Phantom32-Key header only (not query param — prevents log leakage).
//   - After AM_LOCKOUT_ATTEMPTS failed logins the IP is locked for AM_LOCKOUT_S.
//   - Tokens are invalidated on logout or reboot (stored in RAM only).
//
// Usage in main.cpp setup():
//   auth_init();          // load/generate credentials, register /login /logout
// In every route handler (or via auth_protect() wrapper):
//   if (!auth_check()) { auth_reject(); return; }

#include <Arduino.h>
#include <WebServer.h>
#include <Preferences.h>
#include <esp_random.h>
#include <esp_mac.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <string.h>
#include <time.h>

#include "core/TransactionalNvs.h"
#include "core/BrownoutGuard.h"
#include "core/EventBus.h"

extern WebServer server;
extern EventBus g_event_bus;
extern BrownoutGuard g_brownout_guard;

// ============================================================
// CONFIGURATION
// ============================================================

#define AM_SESSION_MAX 8       // max concurrent sessions
#define AM_SESSION_TTL_S 1800  // 30 minutes idle timeout
#define AM_TOKEN_LEN 32        // bytes of session token (hex: 64 chars)
#define AM_PASS_LEN 12         // device-unique password length
#define AM_WIFI_PASS_LEN 63    // max WiFi AP password length (WPA2 spec)
#define AM_API_KEY_LEN 32      // API key length
#define AM_CSRF_LEN 8          // CSRF token bytes (hex: 16 chars; 2^64 entropy)
#define AM_MAX_IPS 16          // IPs to track for lockout
#define AM_LOCKOUT_ATTEMPTS 5  // failed logins before lockout
#define AM_LOCKOUT_S 300       // lockout duration in seconds
#define AM_ADMIN_USER "admin"  // fixed username
#define AM_NVS_NS "phantom32"
#define AM_NVS_PASS_HASH_KEY "ap_pass_h"    // PBKDF2-HMAC-SHA256 hex of password
#define AM_NVS_PASS_SALT_KEY "ap_pass_s"    // random 16-byte salt (hex: 32 chars)
#define AM_NVS_AP_WIFI_PW_KEY "ap_wifi_pw"  // per-device AP WiFi password
#define AM_NVS_APIKEY_KEY "api_key"
#define AM_NVS_INITIALIZED "am_init"
#define AM_NVS_CRED_VER_KEY "am_cred_ver"
#define AM_CRED_VER "3"  // bump to force a one-time reset to random credentials

#define AM_PBKDF2_SALT_LEN 16  // random salt bytes
#define AM_PBKDF2_KEY_LEN 32   // derived key bytes (256-bit)
#define AM_PBKDF2_ITER \
  100000  // work factor (~1 s on ESP32 @ 240 MHz; defensible minimum for constrained hardware)

// ============================================================
// DATA STRUCTURES
// ============================================================

struct AmSession {
  bool active;
  char token[AM_TOKEN_LEN * 2 + 1];      // hex string, 64 chars + NUL
  char csrf_token[AM_CSRF_LEN * 2 + 1];  // per-session CSRF token (32 hex chars)
  uint32_t last_active_s;                // millis()/1000 at last request
  char client_ip[16];                    // dotted-decimal
};

struct AmIpRecord {
  char ip[16];
  uint8_t fail_count;
  uint32_t last_fail_s;
  bool locked;
  uint32_t lock_start_s;
};

// ============================================================
// STATE
// ============================================================

// Externed here, defined once in auth_manager.cpp (ADR-009) so the session
// store, lockout table, and credential hashes are a single shared instance.
// A module pulled into its own translation unit then authenticates against the
// same state main.cpp sees, instead of a private, empty copy that would reject
// every request.
extern AmSession g_am_sessions[AM_SESSION_MAX];
extern AmIpRecord g_am_ips[AM_MAX_IPS];
extern char g_am_password_hash[AM_PBKDF2_KEY_LEN * 2 + 1];  // PBKDF2 hex
extern uint8_t g_am_password_salt[AM_PBKDF2_SALT_LEN];      // random salt
extern char g_am_ap_wifi_password[AM_WIFI_PASS_LEN + 1];    // per-device AP WiFi password
extern char g_am_api_key[AM_API_KEY_LEN * 2 + 1];
extern bool g_am_initialized;

extern uint32_t g_am_total_logins;
extern uint32_t g_am_total_failures;
extern uint32_t g_am_total_logouts;
extern uint32_t g_am_lockout_events;

// ============================================================
// HELPERS
// ============================================================

static void am_bytes_to_hex(const uint8_t *b, int len, char *out) {
  static const char hex_chars[] = "0123456789abcdef";
  for (int i = 0; i < len; i++) {
    out[i * 2] = hex_chars[b[i] >> 4];
    out[i * 2 + 1] = hex_chars[b[i] & 0xF];
  }
  out[len * 2] = '\0';
}

static bool am_hex_to_bytes(const char *hex, uint8_t *out, int len) {
  for (int i = 0; i < len; i++) {
    char hi = hex[i * 2], lo = hex[i * 2 + 1];
    if (!hi || !lo)
      return false;
    auto hv = [](char c) -> int {
      if (c >= '0' && c <= '9')
        return c - '0';
      if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
      if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
      return -1;
    };
    int h = hv(hi), l = hv(lo);
    if (h < 0 || l < 0)
      return false;
    out[i] = (uint8_t)((h << 4) | l);
  }
  return true;
}

static bool am_is_valid_hex(const char *s, size_t expected_len) {
  if (!s)
    return false;
  size_t len = strlen(s);
  if (len != expected_len)
    return false;
  for (size_t i = 0; i < len; i++) {
    char c = s[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
      return false;
  }
  return true;
}

static String am_json_extract_string(const String &json, const char *key) {
  String needle = String("\"") + key + "\"";
  int idx = json.indexOf(needle);
  if (idx < 0)
    return String();
  int colon = json.indexOf(':', idx + needle.length());
  if (colon < 0)
    return String();
  int q1 = json.indexOf('"', colon + 1);
  if (q1 < 0)
    return String();
  String result;
  for (int i = q1 + 1; i < (int)json.length(); i++) {
    char c = json.charAt(i);
    if (c == '"')
      return result;
    if (c == '\\' && i + 1 < (int)json.length()) {
      char next = json.charAt(i + 1);
      if (next == '"' || next == '\\' || next == '/') {
        result += next;
        i++;
        continue;
      }
      if (next == 'n') {
        result += '\n';
        i++;
        continue;
      }
      if (next == 't') {
        result += '\t';
        i++;
        continue;
      }
      result += next;
      i++;
      continue;
    }
    result += c;
  }
  return String();
}

static void am_wipe_string(String &s) {
  size_t len = s.length();
  if (len > 0) {
    volatile char *p = const_cast<volatile char *>(s.c_str());
    for (size_t i = 0; i < len; ++i)
      p[i] = 0;
  }
  s = "";
}

static void am_gen_token(char *out) {
  uint8_t raw[AM_TOKEN_LEN];
  esp_fill_random(raw, AM_TOKEN_LEN);
  am_bytes_to_hex(raw, AM_TOKEN_LEN, out);
}

static void am_gen_csrf_token(char *out) {
  uint8_t raw[AM_CSRF_LEN];
  esp_fill_random(raw, AM_CSRF_LEN);
  am_bytes_to_hex(raw, AM_CSRF_LEN, out);
}

static void am_gen_password(char *out, int len) {
  static const char CHARSET[] =
      "abcdefghjkmnpqrstuvwxyz"  // lowercase (no confusable l,o,i)
      "ABCDEFGHJKMNPQRSTUVWXYZ"  // uppercase
      "23456789";                // digits (no confusable 0,1)
  uint8_t raw[64];
  esp_fill_random(raw, sizeof(raw));
  for (int i = 0; i < len; i++) {
    out[i] = CHARSET[raw[i] % (sizeof(CHARSET) - 1)];
  }
  out[len] = '\0';
}

// PBKDF2-HMAC-SHA256 of password with a random per-device salt.
// Salt is generated once at first boot and stored in NVS; it makes NVS dumps
// non-transferable and forces per-password cost even if the salt leaks.
static bool am_pbkdf2_password(const char *password, const uint8_t *salt, char *hash_hex_out) {
  uint8_t key[AM_PBKDF2_KEY_LEN] = {};
  mbedtls_md_context_t ctx;
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_init(&ctx);
  int ret = mbedtls_md_setup(&ctx, info, 1);
  if (ret != 0) {
    mbedtls_md_free(&ctx);
    memset(key, 0, sizeof(key));
    hash_hex_out[0] = '\0';
    return false;
  }
  ret = mbedtls_pkcs5_pbkdf2_hmac(&ctx, (const uint8_t *)password, strlen(password), salt,
                                  AM_PBKDF2_SALT_LEN, AM_PBKDF2_ITER, AM_PBKDF2_KEY_LEN, key);
  mbedtls_md_free(&ctx);
  if (ret != 0) {
    memset(key, 0, sizeof(key));
    hash_hex_out[0] = '\0';
    return false;
  }
  am_bytes_to_hex(key, AM_PBKDF2_KEY_LEN, hash_hex_out);
  memset(key, 0, sizeof(key));
  return true;
}

// Constant-time string comparison to prevent timing attacks.
static bool am_ct_strcmp(const char *a, const char *b) {
  if (!a || !b)
    return false;
  size_t la = strlen(a), lb = strlen(b);
  if (la != lb)
    return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < la; i++)
    diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

// ============================================================
// IP LOCKOUT
// ============================================================

static AmIpRecord *am_ip_find_or_add(const char *ip) {
  for (int i = 0; i < AM_MAX_IPS; i++) {
    if (g_am_ips[i].ip[0] && strcmp(g_am_ips[i].ip, ip) == 0)
      return &g_am_ips[i];
  }
  // Find an empty or expired slot.
  uint32_t now = millis() / 1000;
  for (int i = 0; i < AM_MAX_IPS; i++) {
    if (!g_am_ips[i].ip[0]) {
      strncpy(g_am_ips[i].ip, ip, 15);
      g_am_ips[i].ip[15] = '\0';
      g_am_ips[i].fail_count = 0;
      g_am_ips[i].locked = false;
      return &g_am_ips[i];
    }
    if (g_am_ips[i].locked && (now - g_am_ips[i].lock_start_s) > AM_LOCKOUT_S) {
      memset(&g_am_ips[i], 0, sizeof(AmIpRecord));
      strncpy(g_am_ips[i].ip, ip, 15);
      g_am_ips[i].ip[15] = '\0';
      return &g_am_ips[i];
    }
  }
  // Reclaim the oldest record whose last failure is outside the lockout window.
  // Records with recent failures are never evicted, so a client cannot clear
  // another client's fail count by cycling through new source addresses.
  uint32_t oldest_ts = UINT32_MAX;
  int oldest_idx = -1;
  for (int i = 0; i < AM_MAX_IPS; i++) {
    if (g_am_ips[i].locked)
      continue;
    if ((now - g_am_ips[i].last_fail_s) <= AM_LOCKOUT_S)
      continue;
    if (g_am_ips[i].last_fail_s < oldest_ts) {
      oldest_ts = g_am_ips[i].last_fail_s;
      oldest_idx = i;
    }
  }
  if (oldest_idx >= 0) {
    memset(&g_am_ips[oldest_idx], 0, sizeof(AmIpRecord));
    strncpy(g_am_ips[oldest_idx].ip, ip, 15);
    g_am_ips[oldest_idx].ip[15] = '\0';
    return &g_am_ips[oldest_idx];
  }
  return nullptr;
}

static bool am_ip_is_locked(const char *ip) {
  uint32_t now = millis() / 1000;
  for (int i = 0; i < AM_MAX_IPS; i++) {
    if (g_am_ips[i].ip[0] && strcmp(g_am_ips[i].ip, ip) == 0) {
      if (!g_am_ips[i].locked)
        return false;
      if ((now - g_am_ips[i].lock_start_s) > AM_LOCKOUT_S) {
        g_am_ips[i].locked = false;
        g_am_ips[i].fail_count = 0;
        return false;
      }
      return true;
    }
  }
  return false;
}

static bool am_ip_table_exhausted() {
  uint32_t now = millis() / 1000;
  for (int i = 0; i < AM_MAX_IPS; i++) {
    if (!g_am_ips[i].ip[0])
      return false;
    if (g_am_ips[i].locked && (now - g_am_ips[i].lock_start_s) > AM_LOCKOUT_S)
      return false;
    if (!g_am_ips[i].locked)
      return false;
  }
  return true;
}

static void am_ip_record_fail(const char *ip) {
  AmIpRecord *r = am_ip_find_or_add(ip);
  if (!r)
    return;
  r->fail_count++;
  r->last_fail_s = millis() / 1000;
  if (r->fail_count >= AM_LOCKOUT_ATTEMPTS && !r->locked) {
    r->locked = true;
    r->lock_start_s = r->last_fail_s;
    g_am_lockout_events++;
    Serial.printf("[AUTH] IP %s locked out after %d failures\n", ip, r->fail_count);
  }
}

static void am_ip_record_success(const char *ip) {
  for (int i = 0; i < AM_MAX_IPS; i++) {
    if (g_am_ips[i].ip[0] && strcmp(g_am_ips[i].ip, ip) == 0) {
      g_am_ips[i].fail_count = 0;
      g_am_ips[i].locked = false;
      return;
    }
  }
}

// ============================================================
// SESSION MANAGEMENT
// ============================================================

static AmSession *am_session_find(const char *token) {
  if (!token || !token[0])
    return nullptr;
  uint32_t now = millis() / 1000;
  for (int i = 0; i < AM_SESSION_MAX; i++) {
    if (!g_am_sessions[i].active)
      continue;
    // Expire idle sessions.
    if ((now - g_am_sessions[i].last_active_s) > AM_SESSION_TTL_S) {
      memset(&g_am_sessions[i], 0, sizeof(AmSession));
      continue;
    }
    if (am_ct_strcmp(g_am_sessions[i].token, token))
      return &g_am_sessions[i];
  }
  return nullptr;
}

static AmSession *am_session_alloc(const char *ip) {
  // Find an empty slot, or evict the oldest.
  uint32_t oldest_ts = UINT32_MAX;
  int oldest_idx = 0;
  for (int i = 0; i < AM_SESSION_MAX; i++) {
    if (!g_am_sessions[i].active) {
      AmSession &s = g_am_sessions[i];
      s.active = true;
      am_gen_token(s.token);
      am_gen_csrf_token(s.csrf_token);
      s.last_active_s = millis() / 1000;
      strncpy(s.client_ip, ip ? ip : "", 15);
      return &s;
    }
    if (g_am_sessions[i].last_active_s < oldest_ts) {
      oldest_ts = g_am_sessions[i].last_active_s;
      oldest_idx = i;
    }
  }
  AmSession &s = g_am_sessions[oldest_idx];
  memset(&s, 0, sizeof(AmSession));
  s.active = true;
  am_gen_token(s.token);
  am_gen_csrf_token(s.csrf_token);
  s.last_active_s = millis() / 1000;
  strncpy(s.client_ip, ip ? ip : "", 15);
  return &s;
}

static void am_session_destroy(const char *token) {
  for (int i = 0; i < AM_SESSION_MAX; i++) {
    if (g_am_sessions[i].active && am_ct_strcmp(g_am_sessions[i].token, token)) {
      memset(&g_am_sessions[i], 0, sizeof(AmSession));
      g_am_total_logouts++;
      return;
    }
  }
}

static int am_session_count() {
  int n = 0;
  uint32_t now = millis() / 1000;
  for (int i = 0; i < AM_SESSION_MAX; i++) {
    if (!g_am_sessions[i].active)
      continue;
    if ((now - g_am_sessions[i].last_active_s) > AM_SESSION_TTL_S) {
      memset(&g_am_sessions[i], 0, sizeof(AmSession));
      continue;
    }
    n++;
  }
  return n;
}

// ============================================================
// CREDENTIAL STORAGE
// ============================================================

static void am_load_or_generate_creds() {
  Preferences prefs;
  if (!prefs.begin(AM_NVS_NS, false)) {
    Serial.printf("[AUTH] CRITICAL: Cannot open NVS namespace — rebooting\n");
    Serial.flush();
    esp_restart();
    return;
  }

  bool initialized = prefs.getBool(AM_NVS_INITIALIZED, false);
  String cred_ver = prefs.getString(AM_NVS_CRED_VER_KEY, "");
  // Migration check: old format has no PBKDF2 salt stored.
  bool has_salt = (prefs.getString(AM_NVS_PASS_SALT_KEY, "").length() == AM_PBKDF2_SALT_LEN * 2);
  // Reset to defaults when: first boot, missing salt, or credential version changed.
  bool need_reset = !initialized || !has_salt || (cred_ver != AM_CRED_VER);

  if (need_reset) {
    if (initialized) {
      Serial.printf("[AUTH] Credential version changed — generating new random credentials\n");
    }
    // Generate cryptographically random per-device dashboard password.
    char plaintext[AM_PASS_LEN + 1];
    am_gen_password(plaintext, AM_PASS_LEN);

    // Generate random per-device PBKDF2 salt.
    uint8_t salt_raw[AM_PBKDF2_SALT_LEN];
    esp_fill_random(salt_raw, AM_PBKDF2_SALT_LEN);
    char salt_hex[AM_PBKDF2_SALT_LEN * 2 + 1];
    am_bytes_to_hex(salt_raw, AM_PBKDF2_SALT_LEN, salt_hex);
    memcpy(g_am_password_salt, salt_raw, AM_PBKDF2_SALT_LEN);

    // Derive PBKDF2 key from random password — plaintext never stored.
    if (!am_pbkdf2_password(plaintext, g_am_password_salt, g_am_password_hash)) {
      Serial.printf("[AUTH] CRITICAL: PBKDF2 derivation failed. Rebooting.\n");
      Serial.flush();
      memset(plaintext, 0, sizeof(plaintext));
      prefs.end();
      esp_restart();
      return;
    }

    // Generate cryptographically random per-device AP WiFi password.
    am_gen_password(g_am_ap_wifi_password, AM_PASS_LEN);

    // Generate API key.
    uint8_t key_raw[AM_API_KEY_LEN];
    esp_fill_random(key_raw, AM_API_KEY_LEN);
    am_bytes_to_hex(key_raw, AM_API_KEY_LEN, g_am_api_key);

    TransactionalNvs txn;
    if (!txn.begin(AM_NVS_NS) || !txn.stage(AM_NVS_PASS_HASH_KEY, g_am_password_hash) ||
        !txn.stage(AM_NVS_PASS_SALT_KEY, salt_hex) ||
        !txn.stage(AM_NVS_AP_WIFI_PW_KEY, g_am_ap_wifi_password) ||
        !txn.stage(AM_NVS_APIKEY_KEY, g_am_api_key) || !txn.commit()) {
      Serial.printf(
          "[AUTH] CRITICAL: NVS write failed during first-boot credential "
          "generation — flash may be full or corrupt. Rebooting.\n");
      Serial.flush();
      memset(plaintext, 0, sizeof(plaintext));
      prefs.end();
      esp_restart();
      return;
    }
    if (!prefs.putBool(AM_NVS_INITIALIZED, true) ||
        !prefs.putString(AM_NVS_CRED_VER_KEY, AM_CRED_VER)) {
      Serial.printf("[AUTH] CRITICAL: Could not mark credentials initialized. Rebooting.\n");
      Serial.flush();
      memset(plaintext, 0, sizeof(plaintext));
      prefs.end();
      esp_restart();
      return;
    }

    Serial.printf("[AUTH] Random credentials generated for this device\n");
    Serial.printf("[AUTH]   Dashboard password : %s\n", plaintext);
    Serial.printf("[AUTH]   AP WiFi password   : %s\n", g_am_ap_wifi_password);
    Serial.printf("[AUTH]   >> SAVE THESE — shown only once at first boot <<\n");
    memset(plaintext, 0, sizeof(plaintext));
  } else {
    // Load stored credentials — plaintext is never stored in NVS.
    String h = prefs.getString(AM_NVS_PASS_HASH_KEY, "");
    String s = prefs.getString(AM_NVS_PASS_SALT_KEY, "");
    String k = prefs.getString(AM_NVS_APIKEY_KEY, "");
    String pw = prefs.getString(AM_NVS_AP_WIFI_PW_KEY, "");
    if (!am_is_valid_hex(h.c_str(), AM_PBKDF2_KEY_LEN * 2) ||
        !am_is_valid_hex(s.c_str(), AM_PBKDF2_SALT_LEN * 2) ||
        !am_is_valid_hex(k.c_str(), AM_API_KEY_LEN * 2) || pw.length() < 8 ||
        pw.length() > AM_WIFI_PASS_LEN) {
      Serial.printf("[AUTH] CRITICAL: Stored credentials malformed — regenerating\n");
      prefs.end();
      need_reset = true;
      prefs.begin(AM_NVS_NS, false);
      // Fall through — will be handled by a recursive call or inline regeneration.
      // For safety, reboot to trigger fresh credential generation.
      prefs.end();
      esp_restart();
      return;
    }
    strncpy(g_am_password_hash, h.c_str(), AM_PBKDF2_KEY_LEN * 2);
    g_am_password_hash[AM_PBKDF2_KEY_LEN * 2] = '\0';
    am_hex_to_bytes(s.c_str(), g_am_password_salt, AM_PBKDF2_SALT_LEN);
    strncpy(g_am_api_key, k.c_str(), AM_API_KEY_LEN * 2);
    g_am_api_key[AM_API_KEY_LEN * 2] = '\0';
    strncpy(g_am_ap_wifi_password, pw.c_str(), AM_WIFI_PASS_LEN);
    g_am_ap_wifi_password[AM_WIFI_PASS_LEN] = '\0';
    Serial.printf("[AUTH] Credentials loaded and validated from NVS\n");
  }
  prefs.end();
}

// Reset to new random credentials (called from /api/auth/reset-creds).
// Uses TransactionalNvs so credentials either fully update or fully roll back.
// Returns the new plaintext password via out_plaintext (caller zeroes after use).
static bool am_reset_credentials(char *out_plaintext) {
  // Snapshot current values for BrownoutGuard backup
  char old_salt_hex[AM_PBKDF2_SALT_LEN * 2 + 1] = {};
  am_bytes_to_hex(g_am_password_salt, AM_PBKDF2_SALT_LEN, old_salt_hex);
  if (!g_brownout_guard.backup(AM_NVS_PASS_HASH_KEY, g_am_password_hash) ||
      !g_brownout_guard.backup(AM_NVS_PASS_SALT_KEY, old_salt_hex) ||
      !g_brownout_guard.backup(AM_NVS_APIKEY_KEY, g_am_api_key) ||
      !g_brownout_guard.beginCriticalWrite()) {
    g_event_bus.emit("auth", EventSeverity::ERROR, "RESET_BACKUP_FAIL",
                     "Failed to persist brownout backup before credential reset", millis());
    return false;
  }

  char plaintext[AM_PASS_LEN + 1];
  am_gen_password(plaintext, AM_PASS_LEN);

  uint8_t new_salt[AM_PBKDF2_SALT_LEN];
  esp_fill_random(new_salt, AM_PBKDF2_SALT_LEN);
  char salt_hex[AM_PBKDF2_SALT_LEN * 2 + 1];
  am_bytes_to_hex(new_salt, AM_PBKDF2_SALT_LEN, salt_hex);

  char new_hash[AM_PBKDF2_KEY_LEN * 2 + 1] = {};
  if (!am_pbkdf2_password(plaintext, new_salt, new_hash)) {
    g_brownout_guard.endCriticalWrite();
    memset(plaintext, 0, sizeof(plaintext));
    return false;
  }

  uint8_t key_raw[AM_API_KEY_LEN];
  esp_fill_random(key_raw, AM_API_KEY_LEN);
  char new_api_key[AM_API_KEY_LEN * 2 + 1] = {};
  am_bytes_to_hex(key_raw, AM_API_KEY_LEN, new_api_key);

  TransactionalNvs txn;
  if (!txn.begin(AM_NVS_NS) || !txn.stage(AM_NVS_PASS_HASH_KEY, new_hash, g_am_password_hash) ||
      !txn.stage(AM_NVS_PASS_SALT_KEY, salt_hex, old_salt_hex) ||
      !txn.stage(AM_NVS_APIKEY_KEY, new_api_key, g_am_api_key)) {
    g_brownout_guard.endCriticalWrite();
    memset(plaintext, 0, sizeof(plaintext));
    return false;
  }

  if (!txn.commit()) {
    if (txn.result().state == TxnState::ROLLED_BACK)
      g_brownout_guard.endCriticalWrite();
    g_event_bus.emit("auth", EventSeverity::ERROR, "CRED_RESET_FAIL",
                     "Transactional credential reset failed — rolled back", millis());
    Serial.printf("[AUTH] ERROR: Credential reset rolled back — previous credentials intact\n");
    memset(plaintext, 0, sizeof(plaintext));
    return false;
  }

  // Commit succeeded — update in-memory state
  strncpy(g_am_password_hash, new_hash, AM_PBKDF2_KEY_LEN * 2);
  memcpy(g_am_password_salt, new_salt, AM_PBKDF2_SALT_LEN);
  strncpy(g_am_api_key, new_api_key, AM_API_KEY_LEN * 2);
  bool finalized = g_brownout_guard.endCriticalWrite();
  if (finalized)
    g_brownout_guard.clearBackups();
  else
    g_event_bus.emit("auth", EventSeverity::WARNING, "CRED_MARKER_FAIL",
                     "Credential reset committed but WIP marker not cleared", millis());

  memset(g_am_sessions, 0, sizeof(g_am_sessions));
  g_event_bus.emit("auth", EventSeverity::INFO, "CRED_RESET", "Credentials reset successfully",
                   millis());
  Serial.printf("[AUTH] Credentials reset (transactional, finalized=%s)\n",
                finalized ? "yes" : "NO");

  if (out_plaintext) {
    strncpy(out_plaintext, plaintext, AM_PASS_LEN);
    out_plaintext[AM_PASS_LEN] = '\0';
  }
  memset(plaintext, 0, sizeof(plaintext));
  return finalized;
}

// ============================================================
// TOKEN EXTRACTION FROM REQUEST
// ============================================================

static String am_extract_token_from_request() {
  // 1. Cookie: phantom32_token=<token>
  String cookie = server.header("Cookie");
  if (cookie.length() > 0) {
    int idx = cookie.indexOf("phantom32_token=");
    if (idx >= 0) {
      String tok = cookie.substring(idx + 16);
      int end = tok.indexOf(';');
      if (end >= 0)
        tok = tok.substring(0, end);
      tok.trim();
      if (tok.length() == AM_TOKEN_LEN * 2)
        return tok;
    }
  }

  // 2. Authorization: Bearer <token>
  String auth = server.header("Authorization");
  if (auth.startsWith("Bearer ")) {
    String tok = auth.substring(7);
    tok.trim();
    if (tok.length() == AM_TOKEN_LEN * 2)
      return tok;
  }

  // Note: ?token= query parameter is intentionally not supported.
  // Tokens in URLs appear in server logs and browser history.
  return "";
}

static String am_extract_api_key() {
  // Header only — query param was removed to prevent key leakage in server logs.
  String hdr = server.header("X-Phantom32-Key");
  if (hdr.length() == AM_API_KEY_LEN * 2)
    return hdr;
  return "";
}

// ============================================================
// CSRF PROTECTION (per-session tokens)
// ============================================================

static AmSession *am_current_session() {
  String tok = am_extract_token_from_request();
  if (tok.length() == 0)
    return nullptr;
  return am_session_find(tok.c_str());
}

static void am_rotate_session_csrf(AmSession *s) {
  if (s)
    am_gen_csrf_token(s->csrf_token);
}

// Verify the request's Origin (or Referer) host matches the host it targets.
// Browsers attach Origin to every state-changing fetch/XHR, same-origin
// requests included, and a cross-site attacker cannot forge Origin to the
// device's own host. An Origin that matches the Host header therefore proves
// the request came from a page this device served. OWASP-recommended
// Origin/Referer CSRF defense, used alongside the per-session token below.
static bool am_same_origin_request() {
  String host = server.hostHeader();  // e.g. "192.168.4.1"
  int hp = host.indexOf(':');
  if (hp >= 0)
    host = host.substring(0, hp);  // strip port
  if (host.length() == 0)
    return false;
  String src = server.header("Origin");
  if (src.length() == 0)
    src = server.header("Referer");
  if (src.length() == 0)
    return false;  // no proof available
  int sep = src.indexOf("//");
  if (sep < 0)
    return false;
  String shost = src.substring(sep + 2);  // strip scheme
  int slash = shost.indexOf('/');
  if (slash >= 0)
    shost = shost.substring(0, slash);  // strip path (Referer)
  int sp = shost.indexOf(':');
  if (sp >= 0)
    shost = shost.substring(0, sp);  // strip port
  return shost.length() > 0 && shost == host;
}

static bool am_check_csrf() {
  AmSession *s = am_current_session();
  if (!s || !s->csrf_token[0])
    return false;
  // 1) Explicit per-session CSRF token (X-CSRF-Token header, or csrf_token in
  //    the JSON body) — used by API clients and scripted callers.
  String hdr = server.header("X-CSRF-Token");
  if (hdr.length() == 0) {
    String body = server.arg("plain");
    hdr = am_json_extract_string(body, "csrf_token");
  }
  if (hdr.length() > 0 && am_ct_strcmp(hdr.c_str(), s->csrf_token))
    return true;
  // 2) Same-origin proof for the device's own browser dashboard, which posts
  //    via fetch() without a custom header. Cross-site forgery stays blocked
  //    because the attacker's Origin cannot match the device host.
  return am_same_origin_request();
}

// ============================================================
// AUTHENTICATION CHECK (call from every route handler)
// ============================================================

static bool auth_check() {
  if (!g_am_initialized)
    return false;

  String client_ip = server.client().remoteIP().toString();

  // Check IP lockout before any credential validation.
  if (am_ip_is_locked(client_ip.c_str()))
    return false;

  // Check API key (for scripted access).
  String api_key = am_extract_api_key();
  if (api_key.length() > 0) {
    if (am_ct_strcmp(api_key.c_str(), g_am_api_key))
      return true;
    am_ip_record_fail(client_ip.c_str());
    return false;
  }

  // Check session token.
  String tok = am_extract_token_from_request();
  if (tok.length() == 0)
    return false;

  AmSession *s = am_session_find(tok.c_str());
  if (!s)
    return false;

  // Refresh idle timer.
  s->last_active_s = millis() / 1000;
  return true;
}

// Send 401 JSON response.
static void auth_reject() {
  server.sendHeader("WWW-Authenticate", "Bearer realm=\"Phantom32\"");
  server.send(
      401, "application/json",
      "{\"error\":\"Unauthorized\",\"hint\":\"POST /login with {\\\"password\\\":\\\"...\\\"}\"}");
}

// Send 403 JSON response (IP locked).
static void auth_reject_locked() {
  server.send(403, "application/json",
              "{\"error\":\"Locked\",\"hint\":\"Too many failed attempts. Try again later.\"}");
}

// Combined auth + CSRF check for POST endpoints.
// Sends appropriate error response (401 or 403) on failure.
static bool auth_check_post() {
  if (!auth_check()) {
    auth_reject();
    return false;
  }
  if (!am_check_csrf()) {
    server.send(403, "application/json", "{\"error\":\"Invalid or missing CSRF token\"}");
    return false;
  }
  return true;
}

// ============================================================
// LOGIN HTML PAGE (PROGMEM)
// ============================================================

static const char AM_LOGIN_PAGE[] PROGMEM = R"rawhtml(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Phantom32 Login</title>
<style>
:root{--bg:#0a0c10;--bg2:#12151c;--border:#2a3045;--accent:#00d4ff;--text:#e0e6f0;--err:#ff4a6e}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Courier New',monospace;
  min-height:100vh;display:flex;align-items:center;justify-content:center}
.card{background:var(--bg2);border:1px solid var(--border);border-radius:8px;
  padding:40px;width:360px;max-width:95vw}
h1{font-size:1.4em;color:var(--accent);margin-bottom:4px;letter-spacing:2px}
.sub{font-size:.75em;color:#8090a0;margin-bottom:28px}
label{display:block;font-size:.8em;color:#8090a0;margin-bottom:6px;letter-spacing:1px}
input{width:100%;padding:10px 14px;background:#0a0c10;border:1px solid var(--border);
  border-radius:4px;color:var(--text);font-family:inherit;font-size:.95em;outline:none;
  transition:border-color .2s}
input:focus{border-color:var(--accent)}
button{margin-top:20px;width:100%;padding:12px;background:var(--accent);color:#000;
  border:none;border-radius:4px;font-family:inherit;font-size:1em;font-weight:bold;
  cursor:pointer;letter-spacing:1px;transition:opacity .2s}
button:hover{opacity:.85}
.err{margin-top:14px;color:var(--err);font-size:.85em;text-align:center;min-height:1.2em}
.hint{margin-top:16px;font-size:.75em;color:#607080;text-align:center}
</style>
</head>
<body>
<div class="card">
  <h1>PHANTOM32</h1>
  <div class="sub">Security Research Firmware</div>
  <form id="f">
    <label>PASSWORD</label>
    <input id="pw" type="password" autocomplete="current-password" placeholder="Enter device password">
    <button type="submit">LOGIN</button>
  </form>
  <div class="err" id="err"></div>
  <div class="hint">Password shown on serial at first boot &mdash; use reset-creds if lost</div>
</div>
<script>
document.getElementById('f').addEventListener('submit',async e=>{
  e.preventDefault();
  const pw=document.getElementById('pw').value;
  const err=document.getElementById('err');
  err.textContent='';
  try{
    const r=await fetch('/login',{method:'POST',
      headers:{'Content-Type':'application/json'},
      credentials:'same-origin',
      body:JSON.stringify({password:pw})});
    const d=await r.json();
    if(r.ok && d.ok){window.location.href='/';}
    else{err.textContent=d.error||'Login failed';}
  }catch(ex){err.textContent='Connection error';}
});
</script>
</body>
</html>
)rawhtml";

// ============================================================
// ROUTE HANDLERS
// ============================================================

static void am_handle_login_page() {
  server.send_P(200, "text/html", AM_LOGIN_PAGE);
}

static void am_handle_login() {
  String client_ip = server.client().remoteIP().toString();

  if (am_ip_is_locked(client_ip.c_str())) {
    auth_reject_locked();
    return;
  }

  String body = server.arg("plain");
  String password = am_json_extract_string(body, "password");

  if (password.length() == 0 && server.hasArg("password")) {
    password = server.arg("password");
  }

  if (password.length() == 0) {
    am_ip_record_fail(client_ip.c_str());
    g_am_total_failures++;
    server.send(400, "application/json", "{\"error\":\"Missing password\"}");
    return;
  }

  if (password.length() > 128) {
    am_ip_record_fail(client_ip.c_str());
    g_am_total_failures++;
    server.send(400, "application/json", "{\"error\":\"Password too long\"}");
    return;
  }

  if (am_ip_table_exhausted()) {
    g_am_total_failures++;
    server.send(429, "application/json", "{\"error\":\"Too many login attempts — try later\"}");
    return;
  }

  char submitted_hash[AM_PBKDF2_KEY_LEN * 2 + 1] = {};
  if (!am_pbkdf2_password(password.c_str(), g_am_password_salt, submitted_hash)) {
    am_wipe_string(password);
    am_wipe_string(body);
    memset(submitted_hash, 0, sizeof(submitted_hash));
    server.send(500, "application/json", "{\"error\":\"Internal authentication error\"}");
    return;
  }
  am_wipe_string(password);
  am_wipe_string(body);
  if (!am_ct_strcmp(submitted_hash, g_am_password_hash)) {
    am_ip_record_fail(client_ip.c_str());
    g_am_total_failures++;
    Serial.printf("[AUTH] Login FAILED from %s\n", client_ip.c_str());
    // Small delay to slow brute-force attempts.
    delay(500);
    server.send(401, "application/json", "{\"error\":\"Invalid password\"}");
    return;
  }

  am_ip_record_success(client_ip.c_str());
  AmSession *s = am_session_alloc(client_ip.c_str());
  if (!s) {
    server.send(503, "application/json", "{\"error\":\"Session table full\"}");
    return;
  }

  g_am_total_logins++;
  Serial.printf("[AUTH] Login OK from %s\n", client_ip.c_str());

  // Set HttpOnly cookie — do NOT return token in body (browser JS cannot read it).
  String cookie = "phantom32_token=";
  cookie += s->token;
  cookie += "; Path=/; HttpOnly; SameSite=Lax";
  server.sendHeader("Set-Cookie", cookie);
  server.send(200, "application/json", "{\"ok\":true}");
}

static void am_handle_logout() {
  if (!auth_check_post())
    return;
  String tok = am_extract_token_from_request();
  if (tok.length() > 0)
    am_session_destroy(tok.c_str());
  // Clear the cookie.
  server.sendHeader("Set-Cookie",
                    "phantom32_token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
  server.send(200, "application/json", "{\"ok\":true}");
}

static void am_handle_status() {
  if (!auth_check()) {
    auth_reject();
    return;
  }
  AmSession *sess = am_current_session();
  String s = "{";
  s += "\"sessions\":" + String(am_session_count());
  s += ",\"csrf_token\":\"" + String(sess ? sess->csrf_token : "") + "\"";
  s += ",\"total_logins\":" + String(g_am_total_logins);
  s += ",\"total_failures\":" + String(g_am_total_failures);
  s += ",\"total_logouts\":" + String(g_am_total_logouts);
  s += ",\"lockout_events\":" + String(g_am_lockout_events);
  s += ",\"locked_ips\":[";
  bool first = true;
  uint32_t now = millis() / 1000;
  for (int i = 0; i < AM_MAX_IPS; i++) {
    if (!g_am_ips[i].locked)
      continue;
    if ((now - g_am_ips[i].lock_start_s) > AM_LOCKOUT_S)
      continue;
    if (!first)
      s += ",";
    s += "{\"ip\":\"" + String(g_am_ips[i].ip) + "\"";
    s += ",\"until\":" + String(AM_LOCKOUT_S - (now - g_am_ips[i].lock_start_s));
    s += ",\"fails\":" + String(g_am_ips[i].fail_count) + "}";
    first = false;
  }
  s += "]}";
  server.send(200, "application/json", s);
}

static void am_handle_reset_creds() {
  if (!auth_check()) {
    auth_reject();
    return;
  }
  if (!am_check_csrf()) {
    server.send(403, "application/json", "{\"error\":\"Invalid or missing CSRF token\"}");
    return;
  }
  char new_pass[AM_PASS_LEN + 1] = {};
  if (!am_reset_credentials(new_pass)) {
    memset(new_pass, 0, sizeof(new_pass));
    server.send(500, "application/json", "{\"error\":\"Credential reset failed\"}");
    return;
  }
  String resp = "{\"ok\":true,\"password\":\"";
  resp += new_pass;
  resp += "\"}";
  memset(new_pass, 0, sizeof(new_pass));
  server.send(200, "application/json", resp);
}

static void am_handle_change_password() {
  if (!auth_check()) {
    auth_reject();
    return;
  }
  if (!am_check_csrf()) {
    server.send(403, "application/json", "{\"error\":\"Invalid or missing CSRF token\"}");
    return;
  }
  String body = server.arg("plain");
  String old_pass = am_json_extract_string(body, "old_password");
  String new_pass = am_json_extract_string(body, "new_password");

  if (old_pass.length() == 0 || new_pass.length() == 0) {
    server.send(400, "application/json", "{\"error\":\"Provide old_password and new_password\"}");
    return;
  }
  if (old_pass.length() > 128) {
    server.send(400, "application/json", "{\"error\":\"Invalid password\"}");
    return;
  }

  char old_hash[AM_PBKDF2_KEY_LEN * 2 + 1] = {};
  if (!am_pbkdf2_password(old_pass.c_str(), g_am_password_salt, old_hash)) {
    memset(old_hash, 0, sizeof(old_hash));
    server.send(500, "application/json", "{\"error\":\"Internal authentication error\"}");
    return;
  }
  if (!am_ct_strcmp(old_hash, g_am_password_hash)) {
    server.send(401, "application/json", "{\"error\":\"Wrong current password\"}");
    return;
  }

  if (new_pass.length() < 8 || new_pass.length() > 128) {
    server.send(400, "application/json", "{\"error\":\"Password must be 8-128 characters\"}");
    return;
  }

  // Backup current values for BrownoutGuard recovery.
  char old_salt_hex[AM_PBKDF2_SALT_LEN * 2 + 1] = {};
  am_bytes_to_hex(g_am_password_salt, AM_PBKDF2_SALT_LEN, old_salt_hex);
  if (!g_brownout_guard.backup(AM_NVS_PASS_HASH_KEY, g_am_password_hash) ||
      !g_brownout_guard.backup(AM_NVS_PASS_SALT_KEY, old_salt_hex) ||
      !g_brownout_guard.beginCriticalWrite()) {
    g_event_bus.emit("auth", EventSeverity::ERROR, "PASS_BACKUP_FAIL",
                     "Failed to persist brownout backup before password change", millis());
    server.send(500, "application/json", "{\"error\":\"Backup persistence failed\"}");
    return;
  }

  // New random salt on every password change.
  uint8_t new_salt[AM_PBKDF2_SALT_LEN];
  esp_fill_random(new_salt, AM_PBKDF2_SALT_LEN);
  char new_salt_hex[AM_PBKDF2_SALT_LEN * 2 + 1];
  am_bytes_to_hex(new_salt, AM_PBKDF2_SALT_LEN, new_salt_hex);

  char new_hash[AM_PBKDF2_KEY_LEN * 2 + 1] = {};
  if (!am_pbkdf2_password(new_pass.c_str(), new_salt, new_hash)) {
    am_wipe_string(old_pass);
    am_wipe_string(new_pass);
    g_brownout_guard.endCriticalWrite();
    memset(new_hash, 0, sizeof(new_hash));
    server.send(500, "application/json", "{\"error\":\"Key derivation failed\"}");
    return;
  }
  am_wipe_string(old_pass);
  am_wipe_string(new_pass);

  TransactionalNvs txn;
  txn.begin(AM_NVS_NS);
  txn.stage(AM_NVS_PASS_HASH_KEY, new_hash, g_am_password_hash);
  txn.stage(AM_NVS_PASS_SALT_KEY, new_salt_hex, old_salt_hex);

  if (!txn.commit()) {
    if (txn.result().state == TxnState::ROLLED_BACK)
      g_brownout_guard.endCriticalWrite();
    g_event_bus.emit("auth", EventSeverity::ERROR, "PASS_CHANGE_FAIL",
                     "Transactional password change failed — rolled back", millis());
    Serial.printf("[AUTH] ERROR: Password change rolled back\n");
    server.send(500, "application/json", "{\"error\":\"NVS write failed\"}");
    return;
  }

  // Commit succeeded — update in-memory state.
  strncpy(g_am_password_hash, new_hash, AM_PBKDF2_KEY_LEN * 2);
  memcpy(g_am_password_salt, new_salt, AM_PBKDF2_SALT_LEN);
  bool pw_finalized = g_brownout_guard.endCriticalWrite();
  if (pw_finalized)
    g_brownout_guard.clearBackups();
  else
    g_event_bus.emit("auth", EventSeverity::WARNING, "PASS_MARKER_FAIL",
                     "Password changed but WIP marker not cleared", millis());

  // Invalidate all existing sessions (force re-login with new password).
  memset(g_am_sessions, 0, sizeof(g_am_sessions));

  g_event_bus.emit("auth", EventSeverity::INFO, "PASS_CHANGE", "Password changed", millis());
  Serial.printf("[AUTH] Password changed (transactional, finalized=%s)\n",
                pw_finalized ? "yes" : "NO");
  if (pw_finalized) {
    server.send(200, "application/json", "{\"ok\":true}");
  } else {
    server.send(500, "application/json",
                "{\"error\":\"Password saved but transaction marker not cleared — "
                "reboot may restore old credentials\"}");
  }
}

static void am_handle_change_wifi_password() {
  if (!auth_check()) {
    auth_reject();
    return;
  }
  if (!am_check_csrf()) {
    server.send(403, "application/json", "{\"error\":\"Invalid or missing CSRF token\"}");
    return;
  }
  String body = server.arg("plain");
  String new_pass = am_json_extract_string(body, "new_password");
  if (new_pass.length() == 0) {
    server.send(400, "application/json", "{\"error\":\"Provide new_password\"}");
    return;
  }
  if (new_pass.length() < 8 || new_pass.length() > 63) {
    server.send(400, "application/json", "{\"error\":\"WiFi password must be 8-63 characters\"}");
    return;
  }
  // Backup current value for BrownoutGuard recovery.
  if (!g_brownout_guard.backup(AM_NVS_AP_WIFI_PW_KEY, g_am_ap_wifi_password) ||
      !g_brownout_guard.beginCriticalWrite()) {
    g_event_bus.emit("auth", EventSeverity::ERROR, "WIFI_BACKUP_FAIL",
                     "Failed to persist brownout backup before WiFi password change", millis());
    server.send(500, "application/json", "{\"error\":\"Backup persistence failed\"}");
    return;
  }

  TransactionalNvs txn;
  txn.begin(AM_NVS_NS);
  txn.stage(AM_NVS_AP_WIFI_PW_KEY, new_pass.c_str(), g_am_ap_wifi_password);

  if (!txn.commit()) {
    if (txn.result().state == TxnState::ROLLED_BACK)
      g_brownout_guard.endCriticalWrite();
    g_event_bus.emit("auth", EventSeverity::ERROR, "WIFI_PASS_FAIL",
                     "Transactional WiFi password change failed — rolled back", millis());
    Serial.printf("[AUTH] ERROR: WiFi password change rolled back\n");
    server.send(500, "application/json", "{\"error\":\"NVS write failed\"}");
    return;
  }

  // Commit succeeded — update in-memory state.
  strlcpy(g_am_ap_wifi_password, new_pass.c_str(), AM_WIFI_PASS_LEN + 1);
  bool wifi_finalized = g_brownout_guard.endCriticalWrite();
  if (wifi_finalized)
    g_brownout_guard.clearBackups();
  else
    g_event_bus.emit("auth", EventSeverity::WARNING, "WIFI_MARKER_FAIL",
                     "WiFi password changed but WIP marker not cleared", millis());

  g_event_bus.emit("auth", EventSeverity::INFO, "WIFI_PASS_CHANGE", "WiFi password changed",
                   millis());
  Serial.printf("[AUTH] WiFi password changed (transactional, finalized=%s) — restart to apply\n",
                wifi_finalized ? "yes" : "NO");
  if (wifi_finalized) {
    server.send(200, "application/json",
                "{\"ok\":true,\"note\":\"Restart device to apply new WiFi password\"}");
  } else {
    server.send(500, "application/json",
                "{\"error\":\"WiFi password saved but transaction marker not cleared — "
                "reboot may restore old credentials\"}");
  }
}

// ============================================================
// PUBLIC API
// ============================================================

inline void auth_init() {
  am_load_or_generate_creds();
  g_am_initialized = true;

  // Public endpoints (no auth required).
  server.on("/login", HTTP_GET, am_handle_login_page);
  server.on("/login", HTTP_POST, am_handle_login);
  server.on("/logout", HTTP_POST, am_handle_logout);

  // Protected auth management endpoints.
  server.on("/api/auth/status", HTTP_GET, am_handle_status);
  server.on("/api/auth/reset-creds", HTTP_POST, am_handle_reset_creds);
  server.on("/api/auth/change-password", HTTP_POST, am_handle_change_password);
  server.on("/api/auth/change-wifi-password", HTTP_POST, am_handle_change_wifi_password);

  Serial.printf("[AUTH] Initialized\n");
}

// Return per-device AP WiFi password (must call auth_init() first).
// FAIL CLOSED: if credentials were not initialized, restart rather than
// fall back to any known or empty password.
inline const char *auth_get_ap_wifi_password() {
  if (!g_am_ap_wifi_password[0]) {
    Serial.printf(
        "[AUTH] FATAL: AP WiFi password not set — auth_init() must be called before WiFi setup\n");
    Serial.flush();
    esp_restart();
  }
  return g_am_ap_wifi_password;
}

// Redirect to login page (use in handlers that serve HTML, not JSON).
static void auth_redirect_login() {
  server.sendHeader("Location", "/login");
  server.send(302, "text/plain", "Redirecting to /login");
}

// Combined check: JSON API → 401, HTML → redirect to /login.
static bool auth_check_or_redirect(bool is_html = false) {
  if (auth_check())
    return true;
  if (is_html)
    auth_redirect_login();
  else
    auth_reject();
  return false;
}

// Print credential recovery info on serial (password is not recoverable from hash).
static void auth_print_credentials() {
  Serial.printf("=== Phantom32 Credentials ===\n");
  Serial.printf("URL:              http://192.168.4.1/\n");
  Serial.printf("AP WiFi password: %s\n",
                g_am_ap_wifi_password[0] ? g_am_ap_wifi_password : "(not loaded)");
  Serial.printf("Dashboard user:   admin\n");
  Serial.printf("Dashboard pass:   not recoverable — use /api/auth/reset-creds\n");
  Serial.printf("API key:          [redacted — use /api/auth/status]\n");
  Serial.printf("=============================\n");
}
