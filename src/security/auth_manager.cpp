// auth_manager.cpp — single definition of the authentication state.
//
// The session store, lockout/IP table, credential hashes, and counters used to
// live as `static` state in auth_manager.h, which is correct only while the
// firmware is a single translation unit (ADR-009). Externalising that state
// here lets a module compiled as its own translation unit authenticate against
// the same session store main.cpp owns, instead of a private empty copy that
// would reject every request. The auth helper functions stay in the header;
// only the shared state lives here.
//
// Firmware-only (build_src_filter +<security/>); the native test environment
// does not compile src/*.cpp and the tests do not include this header.
#include "auth_manager.h"

AmSession g_am_sessions[AM_SESSION_MAX] = {};
AmIpRecord g_am_ips[AM_MAX_IPS] = {};
char g_am_password_hash[AM_PBKDF2_KEY_LEN * 2 + 1] = {};  // PBKDF2 hex
uint8_t g_am_password_salt[AM_PBKDF2_SALT_LEN] = {};      // random salt
char g_am_ap_wifi_password[AM_WIFI_PASS_LEN + 1] = {};    // per-device AP WiFi password
char g_am_api_key[AM_API_KEY_LEN * 2 + 1] = {};
bool g_am_initialized = false;

uint32_t g_am_total_logins = 0;
uint32_t g_am_total_failures = 0;
uint32_t g_am_total_logouts = 0;
uint32_t g_am_lockout_events = 0;

// ---------------------------------------------------------------------------
// Route-auth entry points: single shared definitions (declared in
// auth_manager.h). Every route handler in every translation unit calls these,
// so defining them once here keeps the auth check from being duplicated into
// each extracted module's TU. The am_* helpers they call stay header-static
// and compile into this TU.
// ---------------------------------------------------------------------------
bool auth_check() {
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

void auth_reject() {
  server.sendHeader("WWW-Authenticate", "Bearer realm=\"Phantom32\"");
  server.send(
      401, "application/json",
      "{\"error\":\"Unauthorized\",\"hint\":\"POST /login with {\\\"password\\\":\\\"...\\\"}\"}");
}

bool auth_check_post() {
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
