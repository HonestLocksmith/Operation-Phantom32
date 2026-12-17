#pragma once

// SD Card manager for persistent PCAP captures, scan logs, and pentest reports.
// Auto-detects SD card on SPI bus; creates directory structure on first mount.
// Compiled as its own translation unit (ADR-009); implementation in
// sdcard_manager.cpp. Only the route registrar is public; the SD helpers are
// internal to the .cpp until a caller needs them exported.
void sdm_routes();
