#pragma once
#include <Arduino.h>  // String

// Action-frame flood. Own translation unit (ADR-009); implementation in action_flood.cpp.
bool acf_start(const String &q);
void acf_stop();
void acf_routes();
