#pragma once
#include <Arduino.h>

// PMKID hunt. Own translation unit (ADR-009); implementation in pmkid_hunt.cpp.
bool ph_start(const String &q);
void ph_stop();
void ph_routes();
