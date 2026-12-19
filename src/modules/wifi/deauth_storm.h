#pragma once
#include <Arduino.h>

// deauth_storm — Deauth/disassoc storm detector. Own translation unit (ADR-009/010);
// implementation and all state live in deauth_storm.cpp.
void das_routes();
void das_ingest(const uint8_t *ap_bssid, const uint8_t *client_mac, const char *ssid, uint8_t ch,
                int8_t rssi, uint16_t reason, bool is_disassoc, bool is_broadcast);
#ifdef BOARD_HAS_PSRAM
bool das_psram_alloc();
#endif
