#pragma once
#include <Arduino.h>

// device_tracker — Passive device/presence tracker. Own translation unit (ADR-009/010);
// implementation and all state live in device_tracker.cpp.
void devt_routes();
bool devt_start(const String &);
void devt_stop();
#ifdef BOARD_HAS_PSRAM
bool devt_psram_alloc();
#endif
