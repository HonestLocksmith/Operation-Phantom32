#pragma once
#include <Arduino.h>

// EAP flood. Own translation unit (ADR-009); implementation in eap_flood.cpp.
bool eap_start(const String &q);
void eap_stop();
void eap_routes();
