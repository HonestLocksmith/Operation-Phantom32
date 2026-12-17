#pragma once
#include <Arduino.h>
#include <WebServer.h>
#include <WiFi.h>
#include <cstring>

// Defined once in module.cpp so the tool registry is a single shared instance
// across translation units (see ADR-009). main.cpp assigns these hooks at setup.
extern void (*tool_wifi_suspend)();
extern void (*tool_wifi_resume)();

struct ToolModule {
  const char *slug;
  const char *name;
  const char *desc;
  uint8_t radio;
  bool passive;
  void (*setup)();
  void (*loop)();
  void (*routes)();
  bool (*start)(const String &);
  void (*stop)();
};

// Suite boards (PSRAM, non-LITE) register ~80 tools (base + the extended suite,
// which is CLI/menu/HTTP-registered in g_tools); LITE/native register far fewer,
// so keep the smaller array there to save DRAM.
#if !defined(PHANTOM32_LITE) && !defined(PHANTOM32_NATIVE_TEST)
#define MAX_TOOLS 96
#else
#define MAX_TOOLS 48
#endif
// The tool registry: externed here, defined once in module.cpp (ADR-009) so
// every translation unit that includes module.h shares one registry rather
// than getting its own private (empty) copy.
extern ToolModule g_tools[MAX_TOOLS];
extern int g_tool_count;
extern const char *g_active;

inline void tool_register(const ToolModule &m) {
  if (g_tool_count < MAX_TOOLS)
    g_tools[g_tool_count++] = m;
}
inline const ToolModule *tool_find(const char *s) {
  for (int i = 0; i < g_tool_count; i++)
    if (!strcmp(g_tools[i].slug, s))
      return &g_tools[i];
  return nullptr;
}
inline bool tool_start(const char *s, const String &a) {
  const ToolModule *m = tool_find(s);
  if (!m || m->passive || !m->start)
    return false;
  if (g_active)
    return false;  // any active tool blocks start
  if (m->radio == 1 && tool_wifi_suspend)
    tool_wifi_suspend();  // only suspend WiFi for radio=1 tools
  if (!m->start(a)) {
    if (m->radio == 1 && tool_wifi_resume)
      tool_wifi_resume();
    return false;
  }
  g_active = s;
  return true;
}
inline void tool_stop(const char *s) {
  const ToolModule *m = tool_find(s);
  if (!m || !m->stop)
    return;
  m->stop();
  if (m->radio == 1 && tool_wifi_resume)
    tool_wifi_resume();
  if (g_active && !strcmp(g_active, s))
    g_active = nullptr;
}
