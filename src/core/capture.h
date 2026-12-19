#pragma once
#include <LittleFS.h>
#include <stdint.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

// Shared PCAP capture subsystem (ADR-009). State and helpers are defined once
// in capture.cpp so every tool that captures (handshake, pmkid_hunt) shares a
// single file handle, byte counter, and filesystem lock — identical to the
// original single-translation-unit build where these statics lived in one TU.
extern File g_pcap;
extern char g_pcapName[40];
extern uint32_t g_pcapBytes;
extern SemaphoreHandle_t g_fsLock;
#define PCAP_MAX_BYTES 900000u

void fsLockInit();
bool pcapOpen(const char *tag);
void pcapClose();
void pcapWrite(const uint8_t *frame, uint16_t len);
