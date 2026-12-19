#pragma once
// Arduino.h — native-test HAL shim (ADR-004/010).
//
// Provides just enough of the Arduino core (String, millis/micros, basic
// types) for radio-independent module logic to compile and run on the host,
// so unit tests exercise the REAL extracted module .cpp instead of a mirror.
// Only used by the native test build; never compiled into firmware.
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdarg.h>
#include <ctype.h>

typedef uint8_t byte;

#ifndef PROGMEM
#define PROGMEM
#endif
#ifndef PGM_P
#define PGM_P const char *
#endif
#ifndef PSTR
#define PSTR(s) (s)
#endif
#ifndef F
#define F(s) (s)
#endif
#ifndef constrain
#define constrain(amt, low, high) ((amt) < (low) ? (low) : ((amt) > (high) ? (high) : (amt)))
#endif
#ifndef _min
#define _min(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef _max
#define _max(a, b) ((a) > (b) ? (a) : (b))
#endif

// --- Controllable millisecond clock -----------------------------------------
inline unsigned long &__millis_ref() {
  static unsigned long m = 0;
  return m;
}
inline unsigned long millis() {
  return __millis_ref();
}
inline unsigned long micros() {
  return __millis_ref() * 1000UL;
}
inline void delay(unsigned long ms) {
  __millis_ref() += ms;
}
inline void __set_millis(unsigned long m) {
  __millis_ref() = m;
}
inline void __advance_millis(unsigned long d) {
  __millis_ref() += d;
}

// --- Hardware RNG stub (frames.h / flood transmitters use esp_random) --------
inline uint32_t esp_random() {
  return ((uint32_t)rand() << 16) ^ (uint32_t)rand();
}

// --- Minimal Arduino String --------------------------------------------------
class String {
 public:
  String() { buf_ = strdup(""); }
  String(const char *s) { buf_ = strdup(s ? s : ""); }
  String(const String &o) { buf_ = strdup(o.buf_); }
  String(char c) {
    char t[2] = {c, 0};
    buf_ = strdup(t);
  }
  String(int v) { from_fmt("%d", v); }
  String(unsigned int v) { from_fmt("%u", v); }
  String(long v) { from_fmt("%ld", v); }
  String(unsigned long v) { from_fmt("%lu", v); }
  String(double v, int dec = 2) {
    char f[16];
    snprintf(f, sizeof(f), "%%.%df", dec);
    from_fmt(f, v);
  }
  ~String() { free(buf_); }

  String &operator=(const String &o) {
    if (this != &o) {
      free(buf_);
      buf_ = strdup(o.buf_);
    }
    return *this;
  }
  String &operator=(const char *s) {
    free(buf_);
    buf_ = strdup(s ? s : "");
    return *this;
  }

  String &operator+=(const String &o) { return append(o.buf_); }
  String &operator+=(const char *s) { return append(s ? s : ""); }
  String &operator+=(char c) {
    char t[2] = {c, 0};
    return append(t);
  }

  String operator+(const String &o) const {
    String r(*this);
    r += o;
    return r;
  }
  String operator+(const char *s) const {
    String r(*this);
    r += s;
    return r;
  }

  bool operator==(const char *s) const { return strcmp(buf_, s ? s : "") == 0; }
  bool operator==(const String &o) const { return strcmp(buf_, o.buf_) == 0; }
  bool operator!=(const char *s) const { return !(*this == s); }
  bool operator!=(const String &o) const { return !(*this == o); }

  const char *c_str() const { return buf_; }
  size_t length() const { return strlen(buf_); }
  bool isEmpty() const { return buf_[0] == 0; }
  bool indexOf_has(const char *sub) const { return strstr(buf_, sub) != nullptr; }

  int indexOf(const char *sub) const {
    const char *p = strstr(buf_, sub);
    return p ? (int)(p - buf_) : -1;
  }
  int indexOf(char c) const {
    const char *p = strchr(buf_, c);
    return p ? (int)(p - buf_) : -1;
  }
  void toLowerCase() {
    for (char *p = buf_; *p; ++p)
      *p = (char)tolower((unsigned char)*p);
  }
  void toUpperCase() {
    for (char *p = buf_; *p; ++p)
      *p = (char)toupper((unsigned char)*p);
  }
  long toInt() const { return atol(buf_); }
  double toFloat() const { return atof(buf_); }

 private:
  char *buf_;
  void from_fmt(const char *fmt, ...) {
    char tmp[64];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    buf_ = strdup(tmp);
  }
  String &append(const char *s) {
    size_t n = strlen(buf_) + strlen(s) + 1;
    char *nb = (char *)malloc(n);
    strcpy(nb, buf_);
    strcat(nb, s);
    free(buf_);
    buf_ = nb;
    return *this;
  }
};

inline String operator+(const char *lhs, const String &rhs) {
  return String(lhs) + rhs;
}
