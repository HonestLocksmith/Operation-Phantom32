#pragma once
#include <Arduino.h>  // String

// Null-data flood. Own translation unit (ADR-009); implementation in null_flood.cpp.
bool nf2_start(const String &q);
void nf2_stop();
void nf2_routes();
