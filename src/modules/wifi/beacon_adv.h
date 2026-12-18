#pragma once
#include <Arduino.h>

// Advanced beacon spam. Own translation unit (ADR-009); implementation in beacon_adv.cpp.
bool ba_start(const String &q);
void ba_stop();
void ba_routes();
