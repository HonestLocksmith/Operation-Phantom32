#pragma once
#include <Arduino.h>  // String

// Management-frame flood. Own translation unit (ADR-009); implementation in mgt_flood.cpp.
bool mgf_start(const String &q);
void mgf_stop();
void mgf_routes();
