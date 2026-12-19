#pragma once
#include <Arduino.h>

// WPA handshake capture. Own translation unit (ADR-009); implementation in handshake.cpp.
bool hs_start(const String &q);
void hs_stop();
void hs_routes();
