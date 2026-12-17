#pragma once
#include <Arduino.h>  // String

// I2C slave sniffer (logs bytes received as an I2C slave).
// Compiled as its own translation unit (ADR-009); implementation in
// i2c_sniff.cpp. Only the registry entry points are declared here.
bool i2c_start(const String &q);
void i2c_stop();
void i2c_routes();
