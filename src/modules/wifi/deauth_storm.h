#pragma once
#include <Arduino.h>

// deauth_storm — Deauth/disassoc storm detector AND active multi-vector storm
// transmitter. Own translation unit (ADR-009/010); implementation and all state
// live in deauth_storm.cpp. das_ingest() is fed by the promiscuous sniffer
// (detection); das_start()/das_stop() drive the active 8-vector storm.
void das_routes();
void das_ingest(const uint8_t *ap_bssid, const uint8_t *client_mac, const char *ssid, uint8_t ch,
                int8_t rssi, uint16_t reason, bool is_disassoc, bool is_broadcast);
bool das_start(const String &q);  // begin active multi-vector deauth storm
void das_stop();                  // halt the storm
#ifdef BOARD_HAS_PSRAM
bool das_psram_alloc();
#endif
