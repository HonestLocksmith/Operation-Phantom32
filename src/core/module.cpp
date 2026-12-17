// module.cpp — single definition of the tool registry.
//
// Historically every global here lived as `static` state inside module.h,
// which only works because the firmware is one translation unit (ADR-009).
// Externalising the registry into this .cpp is the first step toward real
// separate compilation: any module that is later pulled into its own
// translation unit can call tool_register/tool_find/tool_start/tool_stop and
// operate on *this* shared registry instead of a private, empty copy of its
// own. The inline helpers stay in module.h; only the state lives here.
//
// Compiled on firmware only (build_src_filter +<core/>); the native test
// environment does not compile src/*.cpp, so this file never needs the
// Arduino SDK that module.h pulls in.
#include "module.h"

ToolModule g_tools[MAX_TOOLS];
int g_tool_count = 0;
const char *g_active = nullptr;

void (*tool_wifi_suspend)() = nullptr;
void (*tool_wifi_resume)() = nullptr;
