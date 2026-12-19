#pragma once
#include <Arduino.h>

// BLE spam. Own translation unit (ADR-009); implementation in ble_spam.cpp.
bool blespam_start(const String &q);
void blespam_loop();
void blespam_stop();
void blespam_routesW();
