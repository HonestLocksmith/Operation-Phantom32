#pragma once
#include <Arduino.h>

// probe_flood — probe-request flood detector AND active flooder. Own
// translation unit (ADR-009/010); implementation and all state live in
// probe_flood.cpp. pfl_ingest() is fed by the promiscuous sniffer (detection);
// pfl_start()/pfl_stop() drive the active probe-request flood transmitter;
// pfl_routes() registers the HTTP API. On PSRAM boards pfl_psram_alloc() is
// called once at boot by extended_modules.h to allocate the module's state.
void pfl_ingest(const uint8_t *client_mac, const char *ssid, int8_t rssi);
void pfl_routes();
bool pfl_start(const String &q);  // begin active probe-request flood
void pfl_stop();                  // halt the flood
#ifdef BOARD_HAS_PSRAM
bool pfl_psram_alloc();
#endif
