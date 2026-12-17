#pragma once
// hs20_scan.h — Hotspot 2.0 / Passpoint network scanner.
// Detects and classifies Passpoint-capable APs by parsing Interworking,
// HS2.0 Indication, Roaming Consortium, and Extended Capabilities elements.
// Prefix: hs20_

#include <Arduino.h>
#include <WiFi.h>

#define HS_MAX_APS 24
#define HS_MAX_OI 8  // roaming consortium OIs per AP

struct HsRoamOI {
  uint8_t len;  // OI length (3 or 5 bytes typical)
  uint8_t data[8];
};

struct HsRecord {
  bool active;
  uint8_t bssid[6];
  char ssid[33];
  uint8_t ch;
  int8_t rssi;
  uint32_t last_seen;

  // Interworking element (ID=107)
  bool interworking;
  uint8_t access_net_type;  // 0=private, 2=free public, 4=personal, 5=emergency
  bool internet_bit;
  uint8_t venue_group;
  uint8_t venue_type;

  // HS2.0 Indication element (vendor OUI 50:6F:9A type 0x10)
  bool hs20;
  uint8_t hs20_version;
  bool dgaf_disabled;  // Downstream Group-Addressed Forwarding Disabled
  bool osu_providers;  // OSU Providers List present
  bool anonymous_nai;

  // Roaming Consortium
  HsRoamOI oi[HS_MAX_OI];
  uint8_t oi_count;

  // ANQP capability (domain list in ANQP - inferred if Interworking present)
  bool anqp_capable;

  // Network authentication type (from ANQP if available)
  uint8_t auth_type;  // 0=accept terms, 1=online enrollment, 2=http redirect, 3=dns redirect
};

static struct {
  HsRecord aps[HS_MAX_APS];
  uint8_t count;
  uint32_t frames_seen;
  bool running;
} g_hs = {};

static bool hs20_mac_eq(const uint8_t *a, const uint8_t *b) {
  return memcmp(a, b, 6) == 0;
}

static HsRecord *hs20_find(const uint8_t *bssid) {
  for (int i = 0; i < HS_MAX_APS; i++)
    if (g_hs.aps[i].active && hs20_mac_eq(g_hs.aps[i].bssid, bssid))
      return &g_hs.aps[i];
  return nullptr;
}

static HsRecord *hs20_alloc(const uint8_t *bssid) {
  for (int i = 0; i < HS_MAX_APS; i++) {
    if (!g_hs.aps[i].active) {
      memset(&g_hs.aps[i], 0, sizeof(g_hs.aps[i]));
      g_hs.aps[i].active = true;
      memcpy(g_hs.aps[i].bssid, bssid, 6);
      g_hs.count++;
      return &g_hs.aps[i];
    }
  }
  uint32_t oldest = UINT32_MAX;
  int idx = 0;
  for (int i = 0; i < HS_MAX_APS; i++)
    if (g_hs.aps[i].last_seen < oldest) {
      oldest = g_hs.aps[i].last_seen;
      idx = i;
    }
  memset(&g_hs.aps[idx], 0, sizeof(g_hs.aps[0]));
  g_hs.aps[idx].active = true;
  memcpy(g_hs.aps[idx].bssid, bssid, 6);
  return &g_hs.aps[idx];
}

static void hs20_parse_interworking(HsRecord *r, const uint8_t *d, uint8_t len) {
  if (len < 1)
    return;
  r->interworking = true;
  r->access_net_type = d[0] & 0x0f;
  r->internet_bit = (d[0] >> 4) & 1;
  if (len >= 3) {
    r->venue_group = d[1];
    r->venue_type = d[2];
  }
  r->anqp_capable = true;
}

static void hs20_parse_hs20(HsRecord *r, const uint8_t *d, uint8_t len) {
  // Vendor specific: OUI 50:6F:9A, type 0x10
  if (len < 5)
    return;
  if (d[0] != 0x50 || d[1] != 0x6f || d[2] != 0x9a || d[3] != 0x10)
    return;
  r->hs20 = true;
  if (len >= 5) {
    uint8_t hs20_ind = d[4];
    r->dgaf_disabled = (hs20_ind & 0x40) != 0;
    r->osu_providers = (hs20_ind & 0x10) != 0;
    r->anonymous_nai = (hs20_ind & 0x20) != 0;
    r->hs20_version = (hs20_ind >> 4) & 0x0f;
  }
}

static void hs20_parse_roaming_consortium(HsRecord *r, const uint8_t *d, uint8_t len) {
  if (len < 2)
    return;
  uint8_t num_anqp = d[0];
  uint8_t oi1_len = (d[1] >> 4) & 0x0f;
  uint8_t oi2_len = d[1] & 0x0f;
  int pos = 2;
  for (int i = 0; i < 3 && pos + 1 <= len && r->oi_count < HS_MAX_OI; i++) {
    uint8_t olen = (i == 0) ? oi1_len : (i == 1) ? oi2_len : 0;
    if (olen == 0)
      break;
    if (pos + olen > len)
      break;
    HsRoamOI &oi = r->oi[r->oi_count++];
    oi.len = olen;
    memcpy(oi.data, d + pos, olen);
    pos += olen;
  }
  (void)num_anqp;
}

void hs20_ingest_frame(const uint8_t *payload, int payload_len, const uint8_t *bssid, int8_t rssi,
                       uint8_t ch) {
  if (!g_hs.running || payload_len < 12)
    return;
  g_hs.frames_seen++;

  HsRecord *r = hs20_find(bssid);
  if (!r)
    r = hs20_alloc(bssid);
  if (!r)
    return;

  r->ch = ch;
  r->rssi = rssi;
  r->last_seen = millis() / 1000;

  int offset = 12;
  while (offset + 2 <= payload_len) {
    uint8_t eid = payload[offset];
    uint8_t elen = payload[offset + 1];
    if (offset + 2 + elen > payload_len)
      break;
    const uint8_t *edata = payload + offset + 2;

    if (eid == 0 && elen > 0 && elen <= 32) {
      memcpy(r->ssid, edata, elen);
      r->ssid[elen] = 0;
    } else if (eid == 107) {
      hs20_parse_interworking(r, edata, elen);
    } else if (eid == 111) {
      hs20_parse_roaming_consortium(r, edata, elen);
    } else if (eid == 221 && elen >= 4) {
      hs20_parse_hs20(r, edata, elen);
    }
    offset += 2 + elen;
  }
}

static String hs20_mac_str(const uint8_t *m) {
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(buf);
}

static String hs20_oi_hex(const HsRoamOI &oi) {
  char buf[18] = {};
  for (int i = 0; i < oi.len && i < 8; i++)
    snprintf(buf + i * 2, 3, "%02X", oi.data[i]);
  return String(buf);
}

static String hs20_json_all() {
  String s = "{\"count\":" + String(g_hs.count);
  s += ",\"records\":[";
  bool first = true;
  for (int i = 0; i < HS_MAX_APS; i++) {
    HsRecord &r = g_hs.aps[i];
    if (!r.active)
      continue;
    if (!first)
      s += ",";
    first = false;
    s += "{\"bssid\":\"" + hs20_mac_str(r.bssid) + "\"";
    s += ",\"ssid\":\"" + String(r.ssid) + "\"";
    s += ",\"ch\":" + String(r.ch);
    s += ",\"rssi\":" + String(r.rssi);
    s += ",\"interworking\":" + String(r.interworking ? 1 : 0);
    s += ",\"internet\":" + String(r.internet_bit ? 1 : 0);
    s += ",\"net_type\":" + String(r.access_net_type);
    s += ",\"hs20\":" + String(r.hs20 ? 1 : 0);
    s += ",\"hs20_ver\":" + String(r.hs20_version);
    s += ",\"dgaf_dis\":" + String(r.dgaf_disabled ? 1 : 0);
    s += ",\"anqp\":" + String(r.anqp_capable ? 1 : 0);
    s += ",\"oi\":[";
    for (int j = 0; j < r.oi_count; j++) {
      if (j)
        s += ",";
      s += "\"" + hs20_oi_hex(r.oi[j]) + "\"";
    }
    s += "]}";
  }
  s += "]}";
  return s;
}

static void hs20_routes() {
  extern WebServer server;
  server.on("/api/hs20_scan/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    g_hs.running = true;
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/hs20_scan/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    g_hs.running = false;
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/hs20_scan/all", HTTP_GET,
            []() { server.send(200, "application/json", hs20_json_all()); });
  server.on("/api/hs20_scan/clear", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    memset(&g_hs, 0, sizeof(g_hs));
    server.send(200, "application/json", "{\"ok\":1}");
  });
}
