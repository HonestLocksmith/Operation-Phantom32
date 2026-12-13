#pragma once
#include "module.h"
#include <SD.h>
#include <SPI.h>

// SD Card manager for persistent PCAP captures, scan logs, and pentest reports
// Auto-detects SD card on SPI bus. Creates directory structure on first mount.

static bool sdm_running = false;
static bool sdm_mounted = false;
static uint32_t sdm_errors = 0;
static int sdm_cs_pin = 5;

// File handles for active logging (heap-allocated to keep them out of DRAM .bss)
static File *sdm_pcap_file = nullptr;
static File *sdm_scan_log = nullptr;
static bool sdm_pcap_active = false;
static bool sdm_scan_active = false;
static uint32_t sdm_pcap_packets = 0;
static uint32_t sdm_scan_entries = 0;

// PCAP file header
static const uint8_t PCAP_HEADER[] = {
    0xD4, 0xC3, 0xB2, 0xA1,  // magic
    0x02, 0x00, 0x04, 0x00,  // version 2.4
    0x00, 0x00, 0x00, 0x00,  // timezone
    0x00, 0x00, 0x00, 0x00,  // sigfigs
    0xFF, 0xFF, 0x00, 0x00,  // snaplen 65535
    0x69, 0x00, 0x00, 0x00   // 802.11
};

static bool sdm_mount() {
  if (sdm_mounted)
    return true;

#if defined(CONFIG_IDF_TARGET_ESP32S3)
  sdm_cs_pin = 10;
#elif defined(ARDUINO_M5STACK_CARDPUTER)
  sdm_cs_pin = 12;
#elif defined(ARDUINO_M5STACK_CORE_ESP32) || defined(ARDUINO_M5STACK_Core2)
  sdm_cs_pin = 4;
#endif

  if (!SD.begin(sdm_cs_pin)) {
    sdm_errors++;
    return false;
  }

  sdm_mounted = true;

  // Create directory structure
  if (!SD.exists("/phantom32"))
    SD.mkdir("/phantom32");
  if (!SD.exists("/phantom32/pcap"))
    SD.mkdir("/phantom32/pcap");
  if (!SD.exists("/phantom32/scans"))
    SD.mkdir("/phantom32/scans");
  if (!SD.exists("/phantom32/reports"))
    SD.mkdir("/phantom32/reports");
  if (!SD.exists("/phantom32/logs"))
    SD.mkdir("/phantom32/logs");
  if (!SD.exists("/phantom32/subghz"))
    SD.mkdir("/phantom32/subghz");

  Serial.printf("[sd] Mounted: %lluMB total, %lluMB used\n", SD.totalBytes() / 1048576,
                SD.usedBytes() / 1048576);
  return true;
}

static void sdm_unmount() {
  if (sdm_pcap_file) {
    sdm_pcap_file->close();
    delete sdm_pcap_file;
    sdm_pcap_file = nullptr;
    sdm_pcap_active = false;
  }
  if (sdm_scan_log) {
    sdm_scan_log->close();
    delete sdm_scan_log;
    sdm_scan_log = nullptr;
    sdm_scan_active = false;
  }
  SD.end();
  sdm_mounted = false;
}

static String sdm_generate_filename(const char *dir, const char *prefix, const char *ext) {
  char buf[64];
  uint32_t ts = millis() / 1000;
  snprintf(buf, sizeof(buf), "/phantom32/%s/%s_%lu.%s", dir, prefix, (unsigned long)ts, ext);
  return String(buf);
}

// Start PCAP capture to SD
static bool sdm_start_pcap() {
  if (!sdm_mounted && !sdm_mount())
    return false;
  if (sdm_pcap_active)
    return false;

  String fname = sdm_generate_filename("pcap", "capture", "pcap");
  sdm_pcap_file = new File(SD.open(fname, FILE_WRITE));
  if (!sdm_pcap_file || !*sdm_pcap_file) {
    delete sdm_pcap_file;
    sdm_pcap_file = nullptr;
    sdm_errors++;
    return false;
  }

  sdm_pcap_file->write(PCAP_HEADER, sizeof(PCAP_HEADER));
  sdm_pcap_packets = 0;
  sdm_pcap_active = true;
  Serial.printf("[sd] PCAP capture started: %s\n", fname.c_str());
  return true;
}

// Write a packet to PCAP
static void sdm_write_pcap_packet(const uint8_t *data, int len) {
  if (!sdm_pcap_active || !sdm_pcap_file || !data || len <= 0)
    return;

  uint32_t ts_sec = millis() / 1000;
  uint32_t ts_usec = (millis() % 1000) * 1000;
  uint32_t caplen = len;
  uint32_t origlen = len;

  sdm_pcap_file->write((uint8_t *)&ts_sec, 4);
  sdm_pcap_file->write((uint8_t *)&ts_usec, 4);
  sdm_pcap_file->write((uint8_t *)&caplen, 4);
  sdm_pcap_file->write((uint8_t *)&origlen, 4);
  sdm_pcap_file->write(data, len);
  sdm_pcap_packets++;

  // Flush every 100 packets
  if (sdm_pcap_packets % 100 == 0)
    sdm_pcap_file->flush();
}

static void sdm_stop_pcap() {
  if (!sdm_pcap_active || !sdm_pcap_file)
    return;
  sdm_pcap_file->flush();
  sdm_pcap_file->close();
  delete sdm_pcap_file;
  sdm_pcap_file = nullptr;
  sdm_pcap_active = false;
  Serial.printf("[sd] PCAP stopped: %u packets\n", sdm_pcap_packets);
}

// Scan logging
static bool sdm_start_scan_log() {
  if (!sdm_mounted && !sdm_mount())
    return false;
  if (sdm_scan_active)
    return false;

  String fname = sdm_generate_filename("scans", "scan", "jsonl");
  sdm_scan_log = new File(SD.open(fname, FILE_WRITE));
  if (!sdm_scan_log || !*sdm_scan_log) {
    delete sdm_scan_log;
    sdm_scan_log = nullptr;
    sdm_errors++;
    return false;
  }

  sdm_scan_entries = 0;
  sdm_scan_active = true;
  return true;
}

static void sdm_log_scan_entry(const char *type, const char *data) {
  if (!sdm_scan_active)
    return;
  char buf[256];
  snprintf(buf, sizeof(buf), "{\"ts\":%lu,\"type\":\"%s\",\"data\":%s}\n",
           (unsigned long)(millis() / 1000), type, data);
  if (!sdm_scan_log)
    return;
  sdm_scan_log->print(buf);
  sdm_scan_entries++;
  if (sdm_scan_entries % 50 == 0)
    sdm_scan_log->flush();
}

static void sdm_stop_scan_log() {
  if (!sdm_scan_active || !sdm_scan_log)
    return;
  sdm_scan_log->flush();
  sdm_scan_log->close();
  delete sdm_scan_log;
  sdm_scan_log = nullptr;
  sdm_scan_active = false;
}

// Write arbitrary file (for reports, subghz recordings, etc.)
static bool sdm_write_file(const char *path, const uint8_t *data, size_t len) {
  if (!sdm_mounted && !sdm_mount())
    return false;
  File f = SD.open(path, FILE_WRITE);
  if (!f)
    return false;
  f.write(data, len);
  f.close();
  return true;
}

static bool sdm_write_string(const char *path, const String &content) {
  if (!sdm_mounted && !sdm_mount())
    return false;
  File f = SD.open(path, FILE_WRITE);
  if (!f)
    return false;
  f.print(content);
  f.close();
  return true;
}

// List files in a directory
static String sdm_list_dir(const char *dir) {
  if (!sdm_mounted)
    return "[]";
  File root = SD.open(dir);
  if (!root || !root.isDirectory())
    return "[]";

  String j = "[";
  bool first = true;
  File f = root.openNextFile();
  while (f) {
    if (!first)
      j += ",";
    j += "{\"name\":\"" + String(f.name()) + "\",\"size\":" + String(f.size()) + "}";
    first = false;
    f = root.openNextFile();
  }
  j += "]";
  return j;
}

// Delete a file
static bool sdm_delete_file(const char *path) {
  if (!sdm_mounted)
    return false;
  return SD.remove(path);
}

static void sdm_routes() {
  extern WebServer server;

  server.on("/api/sd/status", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    uint64_t total_bytes = sdm_mounted ? SD.totalBytes() : 0;
    uint64_t used_bytes = sdm_mounted ? SD.usedBytes() : 0;
    String j = "{\"mounted\":" + String(sdm_mounted ? 1 : 0) +
               ",\"total_mb\":" + String(total_bytes / 1048576) +
               ",\"used_mb\":" + String(used_bytes / 1048576) +
               ",\"pcap_active\":" + String(sdm_pcap_active ? 1 : 0) +
               ",\"pcap_packets\":" + String(sdm_pcap_packets) +
               ",\"scan_active\":" + String(sdm_scan_active ? 1 : 0) +
               ",\"scan_entries\":" + String(sdm_scan_entries) +
               ",\"errors\":" + String(sdm_errors) + "}";
    server.send(200, "application/json", j);
  });

  server.on("/api/sd/mount", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = sdm_mount();
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/sd/unmount", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    sdm_unmount();
    server.send(200, "application/json", "{\"ok\":1}");
  });

  server.on("/api/sd/pcap/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = sdm_start_pcap();
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/sd/pcap/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    sdm_stop_pcap();
    server.send(200, "application/json", "{\"ok\":1,\"packets\":" + String(sdm_pcap_packets) + "}");
  });

  server.on("/api/sd/scan/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = sdm_start_scan_log();
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/sd/scan/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    sdm_stop_scan_log();
    server.send(200, "application/json", "{\"ok\":1}");
  });

  server.on("/api/sd/list", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    String dir = server.hasArg("dir") ? server.arg("dir") : "/phantom32";
    server.send(200, "application/json", sdm_list_dir(dir.c_str()));
  });

  server.on("/api/sd/delete", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    if (!server.hasArg("path")) {
      server.send(400, "application/json", "{\"ok\":0}");
      return;
    }
    bool ok = sdm_delete_file(server.arg("path").c_str());
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/sd/download", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    if (!server.hasArg("path") || !sdm_mounted) {
      server.send(400, "text/plain", "missing path or SD not mounted");
      return;
    }
    File f = SD.open(server.arg("path"));
    if (!f) {
      server.send(404, "text/plain", "not found");
      return;
    }
    server.streamFile(f, "application/octet-stream");
    f.close();
  });
}
