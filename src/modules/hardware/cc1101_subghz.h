#pragma once
#include <Arduino.h>  // String

// CC1101 Sub-GHz radio tool. Compiled as its own translation unit (ADR-009);
// implementation in cc1101_subghz.cpp.
bool subghz_start(const String &q);
void subghz_stop();
void subghz_routes();
