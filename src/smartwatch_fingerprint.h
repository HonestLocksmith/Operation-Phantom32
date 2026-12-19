#pragma once
#include <Arduino.h>

// Smartwatch fingerprint. Own translation unit (ADR-009); implementation in
// smartwatch_fingerprint.cpp.
bool sf_start(const String &q);
void sf_stop();
void sf_routes();
