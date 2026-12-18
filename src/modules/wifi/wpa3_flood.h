#pragma once
#include <Arduino.h>

// WPA3 SAE flood. Own translation unit (ADR-009); implementation in wpa3_flood.cpp.
bool w3_start(const String &q);
void w3_stop();
void w3_routes();
