#pragma once
#include <Arduino.h>  // String

// BSS Transition Management flood. Own translation unit (ADR-009); implementation in btm_flood.cpp.
bool btm_start(const String &q);
void btm_stop();
void btm_routes();
