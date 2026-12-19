#pragma once
// module.h — native-test HAL shim (ADR-004/010).
// Minimal surface for radio-independent module logic tests. The real registry
// is covered by test_module_lifecycle / test_module_descriptor mirrors.
#include <Arduino.h>
#include <WebServer.h>

extern WebServer server;

// Single-active-tool lifecycle helpers used by some modules; stubbed to always
// grant the start so route-handler bodies under test run to completion.
inline bool tool_start(const char *slug, const String &arg) {
  (void)slug;
  (void)arg;
  return true;
}
inline void tool_stop(const char *slug) {
  (void)slug;
}
inline void tool_wifi_suspend() {}
inline void tool_wifi_resume() {}
