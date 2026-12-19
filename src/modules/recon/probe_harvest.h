#pragma once
#include <Arduino.h>

// probe_harvest — Probe-request harvester. Own translation unit (ADR-009/010);
// implementation and all state live in probe_harvest.cpp.
void prh_routes();
bool prh_start(const String &);
void prh_stop();
#ifdef BOARD_HAS_PSRAM
bool prh_psram_alloc();
#endif
