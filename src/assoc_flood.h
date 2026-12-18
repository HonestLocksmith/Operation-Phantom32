#pragma once
#include <Arduino.h>

// Association-request flood. Own translation unit (ADR-009); implementation in assoc_flood.cpp.
bool af_start(const String &q);
void af_stop();
void af_routes();
