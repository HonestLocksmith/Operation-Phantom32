#pragma once
#include <Arduino.h>

// Beacon spam. Own translation unit (ADR-009); implementation in beacon_spam.cpp.
bool bs_start(const String &q);
void bs_stop();
void bs_routes();
