#pragma once
#include <Arduino.h>  // String

// Honeypot tool: opens fake TCP listeners on 22/80/2323 and logs connections.
//
// This is the first tool migrated off the single-translation-unit build
// (ADR-009): the implementation lives in honeypot.cpp and is compiled as its
// own translation unit. Only the registration entry points are declared here
// so main.cpp can wire them into the tool registry; honeypot.cpp authenticates
// against, and registers with, the shared auth/registry state (module.cpp,
// auth_manager.cpp) that is now externalised for exactly this purpose.
bool hp_start(const String &arg);
void hp_stop();
void hp_loop();
void hp_routes();
