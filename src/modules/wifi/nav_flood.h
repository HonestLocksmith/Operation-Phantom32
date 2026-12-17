#pragma once
#include <Arduino.h>  // String

// CTS/RTS NAV DoS. Own translation unit (ADR-009); implementation in nav_flood.cpp.
bool nf_start(const String &q);
void nf_stop();
void nf_routes();
