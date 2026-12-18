#pragma once
#include <Arduino.h>  // String

// Channel Switch Announcement attack. Own translation unit (ADR-009); implementation in
// csa_attack.cpp.
bool csa_start(const String &q);
void csa_stop();
void csa_routes();
