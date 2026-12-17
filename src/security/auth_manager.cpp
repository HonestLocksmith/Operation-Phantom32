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
