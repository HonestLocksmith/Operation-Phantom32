#pragma once
#include <Arduino.h>

// Evil portal (captive portal). Own translation unit (ADR-009); implementation in evil_portal.cpp.
bool ep_start(const String &q);
void ep_stop();
void ep_loop();
void ep_routes();
