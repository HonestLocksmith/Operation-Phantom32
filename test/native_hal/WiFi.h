#pragma once
// WiFi.h — native-test HAL shim (ADR-004/010). AP control and event delivery
// are no-ops on the host; present so modules that drive the AP compile. Their
// radio behaviour is validated by the HIL harness.
#include <Arduino.h>
#include <esp_wifi.h>

typedef enum {
  ARDUINO_EVENT_WIFI_AP_START = 0,
  ARDUINO_EVENT_WIFI_AP_STOP,
  ARDUINO_EVENT_WIFI_AP_STACONNECTED,
  ARDUINO_EVENT_WIFI_AP_STADISCONNECTED,
  ARDUINO_EVENT_MAX,
} WiFiEvent_t;

class WiFiShim {
 public:
  bool softAP(const char *ssid, const char *pass = nullptr, int ch = 1, int hidden = 0,
              int maxcon = 4) {
    (void)ssid;
    (void)pass;
    (void)ch;
    (void)hidden;
    (void)maxcon;
    return true;
  }
  bool softAPdisconnect(bool wifioff = false) {
    (void)wifioff;
    return true;
  }
  template <typename F>
  void onEvent(F fn) {
    (void)fn;
  }
  template <typename F>
  void onEvent(F fn, WiFiEvent_t ev) {
    (void)fn;
    (void)ev;
  }
};

extern WiFiShim WiFi;
