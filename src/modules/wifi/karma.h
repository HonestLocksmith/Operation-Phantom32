#pragma once
#include <Arduino.h>  // String

// KARMA probe-response spoofing. Own translation unit (ADR-009); implementation in karma.cpp.
bool karma_start(const String &q);
void karma_stop();
void karma_routes();
