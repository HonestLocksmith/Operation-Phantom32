#pragma once
#include <Arduino.h>  // String

// Channel-hopping deauth. Own translation unit (ADR-009); implementation in chan_hop_deauth.cpp.
bool chd_start(const String &);
void chd_stop();
void chd_routes();
