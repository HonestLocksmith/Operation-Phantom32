#pragma once
// auth_manager.h — native-test HAL shim (ADR-004/010).
// The real auth layer pulls in Preferences/mbedtls/esp_* and is covered by its
// own mirror suite (test_auth_manager, test_csrf). For module route tests the
// gate is stubbed open so the handler body under test actually runs.
inline bool auth_check() {
  return true;
}
inline bool auth_check_post() {
  return true;
}
inline void auth_reject() {}
