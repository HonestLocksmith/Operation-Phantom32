#pragma once
#include <Arduino.h>  // String

// Multi-target deauth flood. Own translation unit (ADR-009); implementation in deauth_multi.cpp.
bool dm_start(const String &q);
void dm_stop();
void dm_routes();
