#pragma once
#include "module.h"
#include <SD.h>
#include <SPI.h>

// SD Card manager for persistent PCAP captures, scan logs, and pentest reports
// Auto-detects SD card on SPI bus. Creates directory structure on first mount.

static bool sd_running = false;
static bool sd_mounted = false;
static uint32_t sd_errors = 0;
static int sd_cs_pin = 5;
static uint64_t sd_total_bytes = 0;
static uint64_t sd_used_bytes = 0;

// File handles for active logging
static File sd_pcap_file;
static File sd_scan_log;
static File sd_event_log;
static bool sd_pcap_active = false;
static bool sd_scan_active = false;
static uint32_t sd_pcap_packets = 0;
static uint32_t sd_scan_entries = 0;

// PCAP file header
static const uint8_t PCAP_HEADER[] = {
    0xD4, 0xC3, 0xB2, 0xA1,  // magic
    0x02, 0x00, 0x04, 0x00,  // version 2.4
    0x00, 0x00, 0x00, 0x00,  // timezone
    0x00, 0x00, 0x00, 0x00,  // sigfigs
    0xFF, 0xFF, 0x00, 0x00,  // snaplen 65535
    0x69, 0x00, 0x00, 0x00   // 802.11
};

static bool sd_mount() {
  if (sd_mounted)
    return true;

#if defined(CONFIG_IDF_TARGET_ESP32S3)
  sd_cs_pin = 10;
#elif defined(ARDUINO_M5STACK_CARDPUTER)
  sd_cs_pin = 12;
#elif defined(ARDUINO_M5STACK_CORE_ESP32) || defined(ARDUINO_M5STACK_Core2)
  sd_cs_pin = 4;
#endif

  if (!SD.begin(sd_cs_pin)) {
    sd_errors++;
    return false;
  }

  sd_total_bytes = SD.totalBytes();
  sd_used_bytes = SD.usedBytes();
  sd_mounted = true;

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

  Serial.printf("[sd] Mounted: %lluMB total, %lluMB used\n", sd_total_bytes / 1048576,
                sd_used_bytes / 1048576);
  return true;
}

static void sd_unmount() {
  if (sd_pcap_active) {
    sd_pcap_file.close();
    sd_pcap_active = false;
  }
  if (sd_scan_active) {
    sd_scan_log.close();
    sd_scan_active = false;
  }
  SD.end();
  sd_mounted = false;
}

static String sd_generate_filename(const char *dir, const char *prefix, const char *ext) {
  char buf[64];
  uint32_t ts = millis() / 1000;
  snprintf(buf, sizeof(buf), "/phantom32/%s/%s_%lu.%s", dir, prefix, (unsigned long)ts, ext);
  return String(buf);
}

// Start PCAP capture to SD
static bool sd_start_pcap() {
  if (!sd_mounted && !sd_mount())
    return false;
  if (sd_pcap_active)
    return false;

  String fname = sd_generate_filename("pcap", "capture", "pcap");
  sd_pcap_file = SD.open(fname, FILE_WRITE);
  if (!sd_pcap_file) {
    sd_errors++;
    return false;
  }

  sd_pcap_file.write(PCAP_HEADER, sizeof(PCAP_HEADER));
  sd_pcap_packets = 0;
  sd_pcap_active = true;
  Serial.printf("[sd] PCAP capture started: %s\n", fname.c_str());
  return true;
}

// Write a packet to PCAP
static void sd_write_pcap_packet(const uint8_t *data, int len) {
  if (!sd_pcap_active || !data || len <= 0)
    return;

  uint32_t ts_sec = millis() / 1000;
  uint32_t ts_usec = (millis() % 1000) * 1000;
  uint32_t caplen = len;
  uint32_t origlen = len;

  sd_pcap_file.write((uint8_t *)&ts_sec, 4);
  sd_pcap_file.write((uint8_t *)&ts_usec, 4);
  sd_pcap_file.write((uint8_t *)&caplen, 4);
  sd_pcap_file.write((uint8_t *)&origlen, 4);
  sd_pcap_file.write(data, len);
  sd_pcap_packets++;

  // Flush every 100 packets
  if (sd_pcap_packets % 100 == 0)
    sd_pcap_file.flush();
}

static void sd_stop_pcap() {
  if (!sd_pcap_active)
    return;
  sd_pcap_file.flush();
  sd_pcap_file.close();
  sd_pcap_active = false;
  Serial.printf("[sd] PCAP stopped: %u packets\n", sd_pcap_packets);
}

// Scan logging
static bool sd_start_scan_log() {
  if (!sd_mounted && !sd_mount())
    return false;
  if (sd_scan_active)
    return false;

  String fname = sd_generate_filename("scans", "scan", "jsonl");
  sd_scan_log = SD.open(fname, FILE_WRITE);
  if (!sd_scan_log) {
    sd_errors++;
    return false;
  }

  sd_scan_entries = 0;
  sd_scan_active = true;
  return true;
}

static void sd_log_scan_entry(const char *type, const char *data) {
  if (!sd_scan_active)
    return;
  char buf[256];
  snprintf(buf, sizeof(buf), "{\"ts\":%lu,\"type\":\"%s\",\"data\":%s}\n",
           (unsigned long)(millis() / 1000), type, data);
  sd_scan_log.print(buf);
  sd_scan_entries++;
  if (sd_scan_entries % 50 == 0)
    sd_scan_log.flush();
}

static void sd_stop_scan_log() {
  if (!sd_scan_active)
    return;
  sd_scan_log.flush();
  sd_scan_log.close();
  sd_scan_active = false;
}

// Write arbitrary file (for reports, subghz recordings, etc.)
static bool sd_write_file(const char *path, const uint8_t *data, size_t len) {
  if (!sd_mounted && !sd_mount())
    return false;
  File f = SD.open(path, FILE_WRITE);
  if (!f)
    return false;
  f.write(data, len);
  f.close();
  return true;
}

static bool sd_write_string(const char *path, const String &content) {
  if (!sd_mounted && !sd_mount())
    return false;
  File f = SD.open(path, FILE_WRITE);
  if (!f)
    return false;
  f.print(content);
  f.close();
  return true;
}

// List files in a directory
static String sd_list_dir(const char *dir) {
  if (!sd_mounted)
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
static bool sd_delete_file(const char *path) {
  if (!sd_mounted)
    return false;
  return SD.remove(path);
}

static void sd_routes() {
  extern WebServer server;

  server.on("/api/sd/status", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    if (sd_mounted) {
      sd_used_bytes = SD.usedBytes();
      sd_total_bytes = SD.totalBytes();
    }
    String j = "{\"mounted\":" + String(sd_mounted ? 1 : 0) +
               ",\"total_mb\":" + String(sd_total_bytes / 1048576) +
               ",\"used_mb\":" + String(sd_used_bytes / 1048576) +
               ",\"pcap_active\":" + String(sd_pcap_active ? 1 : 0) +
               ",\"pcap_packets\":" + String(sd_pcap_packets) +
               ",\"scan_active\":" + String(sd_scan_active ? 1 : 0) +
               ",\"scan_entries\":" + String(sd_scan_entries) + ",\"errors\":" + String(sd_errors) +
               "}";
    server.send(200, "application/json", j);
  });

  server.on("/api/sd/mount", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = sd_mount();
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/sd/unmount", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    sd_unmount();
    server.send(200, "application/json", "{\"ok\":1}");
  });

  server.on("/api/sd/pcap/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = sd_start_pcap();
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/sd/pcap/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    sd_stop_pcap();
    server.send(200, "application/json", "{\"ok\":1,\"packets\":" + String(sd_pcap_packets) + "}");
  });

  server.on("/api/sd/scan/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = sd_start_scan_log();
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/sd/scan/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    sd_stop_scan_log();
    server.send(200, "application/json", "{\"ok\":1}");
  });

  server.on("/api/sd/list", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    String dir = server.hasArg("dir") ? server.arg("dir") : "/phantom32";
    server.send(200, "application/json", sd_list_dir(dir.c_str()));
  });

  server.on("/api/sd/delete", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    if (!server.hasArg("path")) {
      server.send(400, "application/json", "{\"ok\":0}");
      return;
    }
    bool ok = sd_delete_file(server.arg("path").c_str());
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/sd/download", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    if (!server.hasArg("path") || !sd_mounted) {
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
