#pragma once
#include <Arduino.h>  // String

// ESP-NOW flood. Own translation unit (ADR-009); implementation in espnow_flood.cpp.
bool en_start(const String &q);
void en_stop();
void en_routes();
