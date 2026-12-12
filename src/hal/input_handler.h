#pragma once
#include <Arduino.h>

// Hardware button input for Phantom32 menu navigation
// Supports 3-button (up/down/select) and Cardputer keyboard

enum InputEvent : uint8_t { INPUT_NONE, INPUT_UP, INPUT_DOWN, INPUT_SELECT, INPUT_BACK };

struct InputHandler {
  int pin_up = -1;
  int pin_down = -1;
  int pin_select = -1;
  int pin_back = -1;
  uint32_t debounce_ms = 150;
  uint32_t repeat_ms = 400;
  uint32_t last_event_ms = 0;
  InputEvent last_event = INPUT_NONE;

  void detect() {
#if defined(ARDUINO_M5STACK_CARDPUTER)
    // Cardputer: built-in keyboard matrix — arrow keys and enter
    pin_up = -1;  // handled via keyboard matrix
    pin_down = -1;
    pin_select = -1;
#elif defined(ARDUINO_HELTEC_WIFI_KIT_32)
    pin_select = 0;  // PRG button
#elif defined(ARDUINO_M5STACK_CORE_ESP32)
    pin_up = 37;      // Button A
    pin_select = 38;  // Button B
    pin_down = 39;    // Button C
#elif defined(ARDUINO_M5STACK_Core2) || defined(ARDUINO_M5STACK_CORES3)
    // Touch buttons — handled separately
#elif defined(ARDUINO_LILYGO_T_DISPLAY_S3)
    pin_up = 0;     // Boot button
    pin_down = 14;  // Side button
#else
    // Default: GPIO0 (boot button on most ESP32 boards)
    pin_select = 0;
#endif
  }

  void init() {
    detect();
    if (pin_up >= 0)
      pinMode(pin_up, INPUT_PULLUP);
    if (pin_down >= 0)
      pinMode(pin_down, INPUT_PULLUP);
    if (pin_select >= 0)
      pinMode(pin_select, INPUT_PULLUP);
    if (pin_back >= 0)
      pinMode(pin_back, INPUT_PULLUP);
  }

  InputEvent poll() {
    uint32_t now = millis();
    if (now - last_event_ms < debounce_ms)
      return INPUT_NONE;

    InputEvent ev = INPUT_NONE;

    if (pin_select >= 0 && digitalRead(pin_select) == LOW) {
      ev = INPUT_SELECT;
    } else if (pin_up >= 0 && digitalRead(pin_up) == LOW) {
      ev = INPUT_UP;
    } else if (pin_down >= 0 && digitalRead(pin_down) == LOW) {
      ev = INPUT_DOWN;
    } else if (pin_back >= 0 && digitalRead(pin_back) == LOW) {
      ev = INPUT_BACK;
    }

    // Single-button mode: short press = cycle, long press = select
    if (ev == INPUT_SELECT && pin_up < 0 && pin_down < 0) {
      uint32_t press_start = now;
      while (digitalRead(pin_select) == LOW && (millis() - press_start) < 800)
        delay(10);
      uint32_t held = millis() - press_start;
      if (held >= 500)
        ev = INPUT_SELECT;
      else
        ev = INPUT_DOWN;  // short press cycles through menu
    }

    if (ev != INPUT_NONE) {
      last_event_ms = now;
      last_event = ev;
    }
    return ev;
  }

  bool hasButtons() const { return pin_up >= 0 || pin_down >= 0 || pin_select >= 0; }
};

static InputHandler g_input;
