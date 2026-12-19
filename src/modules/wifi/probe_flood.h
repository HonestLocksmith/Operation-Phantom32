#pragma once
#include <Arduino.h>

// probe_flood — probe-request flood detector. Own translation unit
// (ADR-009/010); implementation and all state live in probe_flood.cpp.
// pfl_ingest() is fed by the promiscuous sniffer; pfl_routes() registers the
// HTTP API. On PSRAM boards pfl_psram_alloc() is called once at boot by
// extended_modules.h to allocate the module's state.
void pfl_ingest(const uint8_t *client_mac, const char *ssid, int8_t rssi);
void pfl_routes();
#ifdef BOARD_HAS_PSRAM
bool pfl_psram_alloc();
#endif
