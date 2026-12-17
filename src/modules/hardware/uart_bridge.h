#pragma once
#include <Arduino.h>  // String

// UART1 <-> USB bridge. Compiled as its own translation unit (ADR-009);
// implementation in uart_bridge.cpp.
bool uart_start(const String &q);
void uart_stop();
void uart_loop();
void uart_routes();
