#pragma once
#include <Arduino.h>  // String

// SPI MOSI sniffer (ISR-sampled). Compiled as its own translation unit
// (ADR-009); implementation in spi_sniff.cpp.
bool spi_start(const String &q);
void spi_stop();
void spi_routes();
