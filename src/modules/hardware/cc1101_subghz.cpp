// cc1101_subghz.cpp — Sub-GHz radio tool (ADR-009 translation unit).
#include "cc1101_subghz.h"
#include <SPI.h>
#include "auth_manager.h"  // auth_check, auth_check_post, auth_reject
#include "module.h"        // tool_start, tool_stop, WebServer

// CC1101 Sub-GHz radio module driver for 433/868/915 MHz
// Wiring: CS=5, GDO0=4, GDO2=2 (configurable via API params)
// Supports: raw TX/RX, signal replay, frequency scanning, jamming detection

static bool subghz_running = false;
static TaskHandle_t subghz_task = nullptr;
static uint32_t subghz_rx_count = 0;
static uint32_t subghz_tx_count = 0;
static uint32_t subghz_errors = 0;

// CC1101 pin config
static int subghz_cs = 5;
static int subghz_gdo0 = 4;
[[maybe_unused]] static int subghz_sck = -1;   // used only on ESP32-S3 (HSPI pins)
[[maybe_unused]] static int subghz_mosi = -1;  // used only on ESP32-S3 (HSPI pins)
[[maybe_unused]] static int subghz_miso = -1;  // used only on ESP32-S3 (HSPI pins)
static bool subghz_detected = false;

// Radio state
static float subghz_freq_mhz = 433.92f;

// Capture buffer
static volatile int subghz_rx_len = 0;

// Signal recording for replay (heap-allocated on demand)
static constexpr int SUBGHZ_RECORD_MAX = 2048;
static uint16_t *subghz_recording = nullptr;
static int subghz_record_len = 0;
static bool subghz_recording_active = false;

// Frequency scanner results
static constexpr int SUBGHZ_SCAN_BINS = 32;
static int16_t *subghz_scan_rssi = nullptr;
static float subghz_scan_start = 433.0f;
static float subghz_scan_end = 434.0f;

// CC1101 register addresses
static constexpr uint8_t CC1101_IOCFG2 = 0x00;
static constexpr uint8_t CC1101_IOCFG0 = 0x02;
static constexpr uint8_t CC1101_FIFOTHR = 0x03;
static constexpr uint8_t CC1101_PKTLEN = 0x06;
static constexpr uint8_t CC1101_PKTCTRL0 = 0x08;
static constexpr uint8_t CC1101_FREQ2 = 0x0D;
static constexpr uint8_t CC1101_FREQ1 = 0x0E;
static constexpr uint8_t CC1101_FREQ0 = 0x0F;
static constexpr uint8_t CC1101_MDMCFG4 = 0x10;
static constexpr uint8_t CC1101_MDMCFG3 = 0x11;
static constexpr uint8_t CC1101_MDMCFG2 = 0x12;
static constexpr uint8_t CC1101_DEVIATN = 0x15;
static constexpr uint8_t CC1101_MCSM1 = 0x16;
static constexpr uint8_t CC1101_MCSM0 = 0x18;
static constexpr uint8_t CC1101_FOCCFG = 0x19;
static constexpr uint8_t CC1101_AGCCTRL2 = 0x1B;
static constexpr uint8_t CC1101_AGCCTRL1 = 0x1C;
static constexpr uint8_t CC1101_AGCCTRL0 = 0x1D;
static constexpr uint8_t CC1101_FREND1 = 0x21;
static constexpr uint8_t CC1101_FREND0 = 0x22;
static constexpr uint8_t CC1101_FSCAL3 = 0x23;
static constexpr uint8_t CC1101_FSCAL2 = 0x24;
static constexpr uint8_t CC1101_FSCAL1 = 0x25;
static constexpr uint8_t CC1101_FSCAL0 = 0x26;
static constexpr uint8_t CC1101_PATABLE = 0x3E;
static constexpr uint8_t CC1101_TXFIFO = 0x3F;
static constexpr uint8_t CC1101_RXFIFO = 0xBF;
static constexpr uint8_t CC1101_RSSI_REG = 0x34;
static constexpr uint8_t CC1101_MARCSTATE = 0x35;

// Strobe commands
static constexpr uint8_t CC1101_SRES = 0x30;
static constexpr uint8_t CC1101_SCAL = 0x33;
static constexpr uint8_t CC1101_SRX = 0x34;
static constexpr uint8_t CC1101_STX = 0x35;
static constexpr uint8_t CC1101_SIDLE = 0x36;
static constexpr uint8_t CC1101_SFRX = 0x3A;
static constexpr uint8_t CC1101_SFTX = 0x3B;

static SPIClass *subghz_spi = nullptr;
#define subghz_spi_settings SPISettings(4000000, MSBFIRST, SPI_MODE0)

static void subghz_cc_select() {
  digitalWrite(subghz_cs, LOW);
}
static void subghz_cc_deselect() {
  digitalWrite(subghz_cs, HIGH);
}

static uint8_t subghz_cc_strobe(uint8_t strobe) {
  subghz_cc_select();
  subghz_spi->beginTransaction(subghz_spi_settings);
  uint8_t status = subghz_spi->transfer(strobe);
  subghz_spi->endTransaction();
  subghz_cc_deselect();
  return status;
}

static void subghz_cc_write_reg(uint8_t addr, uint8_t val) {
  subghz_cc_select();
  subghz_spi->beginTransaction(subghz_spi_settings);
  subghz_spi->transfer(addr);
  subghz_spi->transfer(val);
  subghz_spi->endTransaction();
  subghz_cc_deselect();
}

static uint8_t subghz_cc_read_reg(uint8_t addr) {
  subghz_cc_select();
  subghz_spi->beginTransaction(subghz_spi_settings);
  subghz_spi->transfer(addr | 0x80);
  uint8_t val = subghz_spi->transfer(0);
  subghz_spi->endTransaction();
  subghz_cc_deselect();
  return val;
}

static uint8_t subghz_cc_read_status(uint8_t addr) {
  subghz_cc_select();
  subghz_spi->beginTransaction(subghz_spi_settings);
  subghz_spi->transfer(addr | 0xC0);
  uint8_t val = subghz_spi->transfer(0);
  subghz_spi->endTransaction();
  subghz_cc_deselect();
  return val;
}

static bool subghz_cc_detect() {
  pinMode(subghz_cs, OUTPUT);
  digitalWrite(subghz_cs, HIGH);

#if defined(CONFIG_IDF_TARGET_ESP32S3)
  if (subghz_sck < 0)
    subghz_sck = 12;
  if (subghz_mosi < 0)
    subghz_mosi = 11;
  if (subghz_miso < 0) {
    subghz_miso = 13;
  }
  subghz_spi = new SPIClass(HSPI);
  subghz_spi->begin(subghz_sck, subghz_miso, subghz_mosi, subghz_cs);
#else
  subghz_spi = &SPI;
  subghz_spi->begin();
#endif

  subghz_cc_strobe(CC1101_SRES);
  delay(10);

  // Check partnum/version
  uint8_t partnum = subghz_cc_read_status(0x30);  // PARTNUM
  uint8_t version = subghz_cc_read_status(0x31);  // VERSION
  subghz_detected = (partnum == 0x00 && version == 0x14);
  return subghz_detected;
}

static void subghz_set_freq(float mhz) {
  subghz_freq_mhz = mhz;
  uint32_t freq = (uint32_t)(mhz * 65536.0f / 26.0f * 65536.0f / 65536.0f);
  freq = (uint32_t)(mhz / 26.0f * 65536.0f * 256.0f);
  subghz_cc_write_reg(CC1101_FREQ2, (freq >> 16) & 0xFF);
  subghz_cc_write_reg(CC1101_FREQ1, (freq >> 8) & 0xFF);
  subghz_cc_write_reg(CC1101_FREQ0, freq & 0xFF);
}

static void subghz_init_regs() {
  subghz_cc_strobe(CC1101_SIDLE);
  delay(1);

  subghz_cc_write_reg(CC1101_IOCFG2, 0x0D);  // serial clock
  subghz_cc_write_reg(CC1101_IOCFG0, 0x0D);  // serial data out
  subghz_cc_write_reg(CC1101_FIFOTHR, 0x47);
  subghz_cc_write_reg(CC1101_PKTCTRL0, 0x32);  // async serial, no CRC
  subghz_cc_write_reg(CC1101_MDMCFG4, 0xF5);   // RX BW 58kHz
  subghz_cc_write_reg(CC1101_MDMCFG3, 0x83);
  subghz_cc_write_reg(CC1101_MDMCFG2, 0x30);  // ASK/OOK, no sync
  subghz_cc_write_reg(CC1101_DEVIATN, 0x15);
  subghz_cc_write_reg(CC1101_MCSM1, 0x3F);
  subghz_cc_write_reg(CC1101_MCSM0, 0x18);
  subghz_cc_write_reg(CC1101_FOCCFG, 0x16);
  subghz_cc_write_reg(CC1101_AGCCTRL2, 0x43);
  subghz_cc_write_reg(CC1101_AGCCTRL1, 0x49);
  subghz_cc_write_reg(CC1101_AGCCTRL0, 0x91);
  subghz_cc_write_reg(CC1101_FREND1, 0x56);
  subghz_cc_write_reg(CC1101_FREND0, 0x11);
  subghz_cc_write_reg(CC1101_FSCAL3, 0xE9);
  subghz_cc_write_reg(CC1101_FSCAL2, 0x2A);
  subghz_cc_write_reg(CC1101_FSCAL1, 0x00);
  subghz_cc_write_reg(CC1101_FSCAL0, 0x1F);

  subghz_set_freq(subghz_freq_mhz);

  // Set TX power
  uint8_t pa = 0xC0;  // +10 dBm for 433MHz
  subghz_cc_write_reg(CC1101_PATABLE, pa);

  subghz_cc_strobe(CC1101_SCAL);
  delay(2);
}

static int8_t subghz_get_rssi() {
  uint8_t raw = subghz_cc_read_status(CC1101_RSSI_REG);
  int16_t rssi;
  if (raw >= 128)
    rssi = (int16_t)(raw - 256) / 2 - 74;
  else
    rssi = raw / 2 - 74;
  return (int8_t)rssi;
}

// Record raw signal timing (for replay attacks)
static void IRAM_ATTR subghz_record_isr() {
  static uint32_t last_us = 0;
  uint32_t now_us = micros();
  if (subghz_recording && subghz_record_len < SUBGHZ_RECORD_MAX && subghz_recording_active) {
    uint32_t delta = now_us - last_us;
    if (delta > 65535)
      delta = 65535;
    subghz_recording[subghz_record_len++] = (uint16_t)delta;
  }
  last_us = now_us;
}

static void subghz_start_record() {
  if (!subghz_recording) {
    subghz_recording = (uint16_t *)malloc(SUBGHZ_RECORD_MAX * sizeof(uint16_t));
    if (!subghz_recording)
      return;
  }
  subghz_record_len = 0;
  subghz_recording_active = true;
  subghz_cc_strobe(CC1101_SRX);
  attachInterrupt(digitalPinToInterrupt(subghz_gdo0), subghz_record_isr, CHANGE);
}

static void subghz_stop_record() {
  subghz_recording_active = false;
  detachInterrupt(digitalPinToInterrupt(subghz_gdo0));
  subghz_cc_strobe(CC1101_SIDLE);
}

static void subghz_free_recording() {
  if (subghz_recording) {
    free(subghz_recording);
    subghz_recording = nullptr;
    subghz_record_len = 0;
  }
}

// Replay recorded signal
static void subghz_replay() {
  if (subghz_record_len == 0 || !subghz_recording)
    return;
  subghz_cc_strobe(CC1101_SIDLE);
  subghz_cc_write_reg(CC1101_PKTCTRL0, 0x32);
  pinMode(subghz_gdo0, OUTPUT);

  subghz_cc_strobe(CC1101_STX);
  bool level = false;
  for (int i = 0; i < subghz_record_len; i++) {
    digitalWrite(subghz_gdo0, level ? HIGH : LOW);
    delayMicroseconds(subghz_recording[i]);
    level = !level;
  }
  digitalWrite(subghz_gdo0, LOW);
  subghz_cc_strobe(CC1101_SIDLE);
  pinMode(subghz_gdo0, INPUT);
  subghz_tx_count++;
}

// Frequency scanner
static void subghz_freq_scan() {
  if (!subghz_scan_rssi)
    subghz_scan_rssi = (int16_t *)calloc(SUBGHZ_SCAN_BINS, sizeof(int16_t));
  if (!subghz_scan_rssi)
    return;
  float step = (subghz_scan_end - subghz_scan_start) / SUBGHZ_SCAN_BINS;
  for (int i = 0; i < SUBGHZ_SCAN_BINS; i++) {
    float f = subghz_scan_start + step * i;
    subghz_set_freq(f);
    subghz_cc_strobe(CC1101_SRX);
    delay(2);
    subghz_scan_rssi[i] = subghz_get_rssi();
    subghz_cc_strobe(CC1101_SIDLE);
  }
  subghz_set_freq(subghz_freq_mhz);
}

// Jammer detection — monitors RSSI for sustained high power
static bool subghz_jammer_detected = false;
static int subghz_jam_threshold = -30;

static void subghz_check_jammer() {
  int high_count = 0;
  for (int i = 0; i < 10; i++) {
    int8_t rssi = subghz_get_rssi();
    if (rssi > subghz_jam_threshold)
      high_count++;
    delay(5);
  }
  subghz_jammer_detected = (high_count >= 8);
}

static void subghz_run(void *) {
  subghz_rx_count = 0;
  subghz_tx_count = 0;
  subghz_errors = 0;

  if (!subghz_cc_detect()) {
    subghz_errors++;
    Serial.println("[subghz] CC1101 not detected");
    subghz_running = false;
    subghz_task = nullptr;
    vTaskDelete(nullptr);
    return;
  }

  subghz_init_regs();
  subghz_cc_strobe(CC1101_SRX);
  Serial.printf("[subghz] Listening on %.3f MHz\n", subghz_freq_mhz);

  while (subghz_running) {
    if (digitalRead(subghz_gdo0) == HIGH) {
      subghz_rx_count++;
    }
    // Periodic jammer check
    static uint32_t last_jam_check = 0;
    if (millis() - last_jam_check > 5000) {
      subghz_check_jammer();
      last_jam_check = millis();
    }
    vTaskDelay(pdMS_TO_TICKS(10));
  }

  subghz_cc_strobe(CC1101_SIDLE);
  subghz_task = nullptr;
  vTaskDelete(nullptr);
}

bool subghz_start(const String &q) {
  if (subghz_running)
    return false;
  int i;
  if ((i = q.indexOf("freq=")) >= 0)
    subghz_freq_mhz = q.substring(i + 5).toFloat();
  if ((i = q.indexOf("cs=")) >= 0)
    subghz_cs = q.substring(i + 3).toInt();
  if ((i = q.indexOf("gdo0=")) >= 0)
    subghz_gdo0 = q.substring(i + 5).toInt();
  subghz_running = true;
  xTaskCreate(subghz_run, "subghz", 8192, nullptr, 5, &subghz_task);
  return true;
}

void subghz_stop() {
  subghz_stop_record();
  subghz_free_recording();
  subghz_running = false;
}

void subghz_routes() {
  extern WebServer server;

  server.on("/api/subghz/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    String q = server.hasArg("plain") ? server.arg("plain") : "";
    bool ok = tool_start("subghz", q);
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/subghz/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    tool_stop("subghz");
    server.send(200, "application/json", "{\"ok\":1}");
  });

  server.on("/api/subghz/status", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    String j =
        "{\"running\":" + String(subghz_running ? 1 : 0) +
        ",\"detected\":" + String(subghz_detected ? 1 : 0) +
        ",\"freq_mhz\":" + String(subghz_freq_mhz, 3) + ",\"rx_count\":" + String(subghz_rx_count) +
        ",\"tx_count\":" + String(subghz_tx_count) + ",\"rssi\":" + String(subghz_get_rssi()) +
        ",\"jammer\":" + String(subghz_jammer_detected ? 1 : 0) +
        ",\"recording_len\":" + String(subghz_record_len) + ",\"errors\":" + String(subghz_errors) +
        "}";
    server.send(200, "application/json", j);
  });

  server.on("/api/subghz/set_freq", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    if (server.hasArg("mhz")) {
      float f = server.arg("mhz").toFloat();
      if (f >= 300.0f && f <= 928.0f) {
        subghz_set_freq(f);
        server.send(200, "application/json", "{\"ok\":1,\"freq\":" + String(f, 3) + "}");
      } else {
        server.send(400, "application/json", "{\"ok\":0,\"error\":\"freq out of range\"}");
      }
    }
  });

  server.on("/api/subghz/record", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    subghz_start_record();
    server.send(200, "application/json", "{\"ok\":1}");
  });

  server.on("/api/subghz/stop_record", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    subghz_stop_record();
    server.send(200, "application/json",
                "{\"ok\":1,\"samples\":" + String(subghz_record_len) + "}");
  });

  server.on("/api/subghz/replay", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    if (subghz_record_len == 0) {
      server.send(400, "application/json", "{\"ok\":0,\"error\":\"no recording\"}");
      return;
    }
    subghz_replay();
    server.send(200, "application/json", "{\"ok\":1}");
  });

  server.on("/api/subghz/scan", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    if (server.hasArg("start"))
      subghz_scan_start = server.arg("start").toFloat();
    if (server.hasArg("end"))
      subghz_scan_end = server.arg("end").toFloat();
    subghz_freq_scan();
    String j = "{\"bins\":[";
    for (int i = 0; subghz_scan_rssi && i < SUBGHZ_SCAN_BINS; i++) {
      if (i)
        j += ",";
      j += String(subghz_scan_rssi[i]);
    }
    j += "],\"start\":" + String(subghz_scan_start, 3) + ",\"end\":" + String(subghz_scan_end, 3) +
         "}";
    server.send(200, "application/json", j);
  });

  server.on("/api/subghz/recording", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    String j = "{\"len\":" + String(subghz_record_len) + ",\"data\":[";
    for (int i = 0; i < subghz_record_len && i < 1024; i++) {
      if (i)
        j += ",";
      j += String(subghz_recording[i]);
    }
    j += "]}";
    server.send(200, "application/json", j);
  });
}
