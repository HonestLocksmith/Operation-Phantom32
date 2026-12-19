#pragma once
// esp_wifi.h — native-test HAL shim (ADR-004/010).
// Promiscuous-mode types and stubs so modules that register sniffers compile on
// the host. Detection logic is tested by calling the parsed-input functions
// directly; raw 802.11 capture is the HIL harness's domain.
#include <stdint.h>
#include <stddef.h>

typedef int esp_err_t;
#ifndef ESP_OK
#define ESP_OK 0
#endif

typedef enum {
  WIFI_PKT_MGMT,
  WIFI_PKT_CTRL,
  WIFI_PKT_DATA,
  WIFI_PKT_MISC,
} wifi_promiscuous_pkt_type_t;

typedef struct {
  signed rssi : 8;
  unsigned rate : 5;
  unsigned : 1;
  unsigned sig_mode : 2;
  unsigned : 16;
  unsigned mcs : 7;
  unsigned cwb : 1;
  unsigned : 16;
  unsigned smoothing : 1;
  unsigned not_sounding : 1;
  unsigned : 1;
  unsigned aggregation : 1;
  unsigned stbc : 2;
  unsigned fec_coding : 1;
  unsigned sgi : 1;
  signed noise_floor : 8;
  unsigned ampdu_cnt : 8;
  unsigned channel : 4;
  unsigned secondary_channel : 4;
  unsigned : 8;
  unsigned timestamp : 32;
  unsigned : 32;
  unsigned : 31;
  unsigned ant : 1;
  unsigned sig_len : 12;
  unsigned : 12;
  unsigned rx_state : 8;
} wifi_pkt_rx_ctrl_t;

typedef struct {
  wifi_pkt_rx_ctrl_t rx_ctrl;
  uint8_t payload[0];
} wifi_promiscuous_pkt_t;

typedef struct {
  uint32_t filter_mask;
} wifi_promiscuous_filter_t;

#define WIFI_PROMIS_FILTER_MASK_MGMT (1 << 0)
#define WIFI_PROMIS_FILTER_MASK_CTRL (1 << 1)
#define WIFI_PROMIS_FILTER_MASK_DATA (1 << 2)

typedef void (*wifi_promiscuous_cb_t)(void *buf, wifi_promiscuous_pkt_type_t type);

typedef enum {
  WIFI_SECOND_CHAN_NONE,
  WIFI_SECOND_CHAN_ABOVE,
  WIFI_SECOND_CHAN_BELOW,
} wifi_second_chan_t;

typedef enum { WIFI_IF_STA, WIFI_IF_AP } wifi_interface_t;

inline esp_err_t esp_wifi_get_channel(uint8_t *primary, wifi_second_chan_t *second) {
  if (primary)
    *primary = 1;
  if (second)
    *second = WIFI_SECOND_CHAN_NONE;
  return ESP_OK;
}
inline esp_err_t esp_wifi_80211_tx(wifi_interface_t ifx, const void *buf, int len, bool sys_seq) {
  (void)ifx;
  (void)buf;
  (void)len;
  (void)sys_seq;
  return ESP_OK;
}

inline esp_err_t esp_wifi_set_promiscuous(bool en) {
  (void)en;
  return ESP_OK;
}
inline esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb) {
  (void)cb;
  return ESP_OK;
}
inline esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *f) {
  (void)f;
  return ESP_OK;
}
inline esp_err_t esp_wifi_set_channel(uint8_t primary, int second) {
  (void)primary;
  (void)second;
  return ESP_OK;
}
