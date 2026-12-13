#pragma once
#include <Arduino.h>
#include "display_driver.h"
#include "input_handler.h"

// On-device menu system for Phantom32
// Renders tool list, status, and stats on OLED/TFT displays

enum MenuPage : uint8_t { MENU_HOME, MENU_TOOLS, MENU_STATUS, MENU_NETWORK, MENU_SETTINGS };

struct MenuItem {
  const char *label;
  MenuPage page;
};

static const MenuItem g_main_menu[] = {
    {"Tools", MENU_TOOLS},
    {"Status", MENU_STATUS},
    {"Network", MENU_NETWORK},
    {"Settings", MENU_SETTINGS},
};
static constexpr int MAIN_MENU_COUNT = 4;

struct MenuSystem {
  MenuPage current_page = MENU_HOME;
  int cursor = 0;
  int scroll_offset = 0;
  int max_visible = 6;  // lines visible on OLED (64px / 10px per line)
  bool needs_redraw = true;
  uint32_t last_draw_ms = 0;
  uint32_t draw_interval_ms = 100;
  bool initialized = false;

  void init() {
    if (g_display.type == DISP_NONE) {
      if (!g_display.detect())
        return;
    }
    g_display.init();
    g_input.init();

    if (g_display.type == DISP_OLED_128x64)
      max_visible = 5;  // header takes one line
    else
      max_visible = 10;

    initialized = true;
    needs_redraw = true;
  }

  void handleInput() {
    if (!initialized)
      return;
    InputEvent ev = g_input.poll();
    if (ev == INPUT_NONE)
      return;

    needs_redraw = true;

    switch (ev) {
      case INPUT_UP:
        if (cursor > 0)
          cursor--;
        if (cursor < scroll_offset)
          scroll_offset = cursor;
        break;

      case INPUT_DOWN: {
        int max_items = getItemCount();
        if (cursor < max_items - 1)
          cursor++;
        if (cursor >= scroll_offset + max_visible)
          scroll_offset = cursor - max_visible + 1;
        break;
      }

      case INPUT_SELECT:
        onSelect();
        break;

      case INPUT_BACK:
        if (current_page != MENU_HOME) {
          current_page = MENU_HOME;
          cursor = 0;
          scroll_offset = 0;
        }
        break;

      default:
        break;
    }
  }

  int getItemCount() {
    extern int g_tool_count;
    switch (current_page) {
      case MENU_HOME:
        return MAIN_MENU_COUNT;
      case MENU_TOOLS:
        return g_tool_count;
      default:
        return 0;
    }
  }

  void onSelect() {
    extern ToolModule g_tools[];
    extern int g_tool_count;
    extern const char *g_active;

    if (current_page == MENU_HOME) {
      current_page = g_main_menu[cursor].page;
      cursor = 0;
      scroll_offset = 0;
    } else if (current_page == MENU_TOOLS) {
      if (cursor < g_tool_count) {
        const char *slug = g_tools[cursor].slug;
        if (g_active && strcmp(g_active, slug) == 0) {
          tool_stop(slug);
        } else if (!g_active) {
          tool_start(slug, "");
        }
      }
    }
  }

  void draw() {
    if (!initialized || !needs_redraw)
      return;
    uint32_t now = millis();
    if (now - last_draw_ms < draw_interval_ms)
      return;
    last_draw_ms = now;
    needs_redraw = false;

    g_display.clear();

    switch (current_page) {
      case MENU_HOME:
        drawHome();
        break;
      case MENU_TOOLS:
        drawTools();
        break;
      case MENU_STATUS:
        drawStatus();
        break;
      case MENU_NETWORK:
        drawNetwork();
        break;
      case MENU_SETTINGS:
        drawSettings();
        break;
    }

    g_display.flush();
  }

  void drawHeader(const char *title) {
    g_display.drawString(0, 0, title);
    g_display.drawHLine(0, 9, g_display.width);
  }

  void drawHome() {
    drawHeader("Phantom32");
    for (int i = 0; i < MAIN_MENU_COUNT && i < max_visible; i++) {
      int y = 12 + i * 10;
      if (i == cursor) {
        g_display.fillRect(0, y - 1, g_display.width, 10);
        // Draw inverted text — clear the pixels for the text area
        for (int cx = 2; cx < (int)(2 + strlen(g_main_menu[i].label) * 6); cx++)
          for (int cy = y; cy < y + 7; cy++)
            g_display.setPixel(cx, cy, false);
        // Redraw chars inverted
        const char *s = g_main_menu[i].label;
        int x = 2;
        while (*s) {
          if (*s >= 32 && *s <= 126) {
            int idx = *s - 32;
            for (int col = 0; col < 5; col++) {
              uint8_t line = pgm_read_byte(&font5x7[idx][col]);
              for (int row = 0; row < 7; row++) {
                g_display.setPixel(x + col, y + row, !(line & (1 << row)));
              }
            }
          }
          x += 6;
          s++;
        }
      } else {
        g_display.drawString(2, y, g_main_menu[i].label);
      }
    }
  }

  void drawMenuList(const char *title, int count, const char *(*getLabel)(int)) {
    drawHeader(title);
    for (int vi = 0; vi < max_visible && (scroll_offset + vi) < count; vi++) {
      int idx = scroll_offset + vi;
      int y = 12 + vi * 10;
      const char *label = getLabel(idx);
      if (idx == cursor) {
        g_display.drawString(0, y, ">");
      }
      g_display.drawString(8, y, label);
    }
    // Scroll indicator
    if (count > max_visible) {
      int bar_h = max_visible * 10;
      int thumb_h = bar_h * max_visible / count;
      if (thumb_h < 3)
        thumb_h = 3;
      int thumb_y = 12 + (bar_h - thumb_h) * scroll_offset / (count - max_visible);
      g_display.fillRect(g_display.width - 2, thumb_y, 2, thumb_h);
    }
  }

  static const char *toolLabel(int idx) {
    extern ToolModule g_tools[];
    extern const char *g_active;
    static char buf[22];
    const char *name = g_tools[idx].name;
    bool active = g_active && strcmp(g_active, g_tools[idx].slug) == 0;
    snprintf(buf, sizeof(buf), "%s%s", active ? "*" : " ", name);
    return buf;
  }

  void drawTools() {
    extern int g_tool_count;
    drawMenuList("Tools", g_tool_count, toolLabel);
  }

  void drawStatus() {
    drawHeader("Status");
    extern const char *g_active;
    extern int g_tool_count;

    char buf[22];
    snprintf(buf, sizeof(buf), "Heap: %luK", (unsigned long)(ESP.getFreeHeap() / 1024));
    g_display.drawString(2, 12, buf);

    snprintf(buf, sizeof(buf), "Tools: %d", g_tool_count);
    g_display.drawString(2, 22, buf);

    if (g_active) {
      g_display.drawString(2, 32, "Active:");
      g_display.drawString(2, 42, g_active);
    } else {
      g_display.drawString(2, 32, "Active: none");
    }

    int pct = 100 - (ESP.getFreeHeap() * 100 / ESP.getHeapSize());
    g_display.drawString(2, 54, "RAM");
    g_display.drawProgressBar(26, 54, 98, 8, pct);
  }

  void drawNetwork() {
    drawHeader("Network");
    g_display.drawString(2, 12, "SSID: Phantom32");

    char buf[22];
    snprintf(buf, sizeof(buf), "IP: %s", WiFi.softAPIP().toString().c_str());
    g_display.drawString(2, 22, buf);

    snprintf(buf, sizeof(buf), "Clients: %d", WiFi.softAPgetStationNum());
    g_display.drawString(2, 32, buf);

    snprintf(buf, sizeof(buf), "Ch: %d", WiFi.channel());
    g_display.drawString(2, 42, buf);

    uint8_t mac[6];
    WiFi.softAPmacAddress(mac);
    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3],
             mac[4], mac[5]);
    g_display.drawString(2, 52, buf);
  }

  void drawSettings() {
    drawHeader("Settings");
    g_display.drawString(2, 12, "Version: 3.7.0");

    char buf[22];
    snprintf(buf, sizeof(buf), "Flash: %luMB",
             (unsigned long)(ESP.getFlashChipSize() / 1024 / 1024));
    g_display.drawString(2, 22, buf);

    uint32_t psram = ESP.getPsramSize();
    if (psram > 0) {
      snprintf(buf, sizeof(buf), "PSRAM: %luKB", (unsigned long)(psram / 1024));
      g_display.drawString(2, 32, buf);
    } else {
      g_display.drawString(2, 32, "PSRAM: none");
    }

    snprintf(buf, sizeof(buf), "Uptime: %lus", (unsigned long)(millis() / 1000));
    g_display.drawString(2, 42, buf);

    g_display.drawString(2, 54, "phantom32.dev");
  }

  void tick() {
    handleInput();
    // Periodic status refresh
    if (current_page == MENU_STATUS || current_page == MENU_NETWORK) {
      if (millis() - last_draw_ms > 1000)
        needs_redraw = true;
    }
    draw();
  }
};

static MenuSystem g_menu;
