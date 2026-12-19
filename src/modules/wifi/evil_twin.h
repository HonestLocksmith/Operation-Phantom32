#pragma once
#include <Arduino.h>

// evil_twin — Evil-twin AP + captive portal. Own translation unit (ADR-009/010);
// implementation and all state live in evil_twin.cpp.
void et_routes();
void et_stop();
#ifdef BOARD_HAS_PSRAM
bool et_psram_alloc();
#endif
