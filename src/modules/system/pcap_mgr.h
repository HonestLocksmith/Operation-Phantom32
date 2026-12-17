#pragma once

// PCAP file manager: list, download, delete captures stored on LittleFS.
// Routes-only module (no tool state); compiled as its own translation unit
// (ADR-009). Implementation in pcap_mgr.cpp.
void pcapmgr_routes();
