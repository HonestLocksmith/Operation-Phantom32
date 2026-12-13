#pragma once
#include "module.h"
#include <LittleFS.h>

// Lightweight plugin/scripting engine for user-defined automation
// Users upload simple scripts via the web dashboard that chain tool actions.
// Script language: line-based commands, one per line:
//   start <tool> [params]    — start a tool
//   stop <tool>              — stop a tool
//   wait <ms>                — delay execution
//   set_freq <mhz>           — set sub-GHz frequency
//   set_channel <ch>         — set WiFi channel
//   log <message>            — write to plugin log
//   loop <count>             — repeat next N lines, count times
//   end                      — end loop block
//   if_running <tool>        — execute next line only if tool running
//   if_not_running <tool>    — execute next line only if tool not running

static constexpr int PLUGIN_MAX_SCRIPTS = 16;
static constexpr int PLUGIN_MAX_LINES = 64;
static constexpr int PLUGIN_MAX_LINE_LEN = 128;
static constexpr int PLUGIN_LOG_SIZE = 2048;

struct PluginScript {
  char name[32];
  char lines[PLUGIN_MAX_LINES][PLUGIN_MAX_LINE_LEN];
  int line_count;
  bool enabled;
  bool autorun;
};

static PluginScript plugin_scripts[PLUGIN_MAX_SCRIPTS];
static int plugin_script_count = 0;
static bool plugin_running = false;
static int plugin_current = -1;
static int plugin_pc = 0;
static String plugin_log;
static TaskHandle_t plugin_task = nullptr;
static uint32_t plugin_exec_count = 0;
static uint32_t plugin_errors = 0;

static void plugin_log_msg(const char *msg) {
  if (plugin_log.length() > PLUGIN_LOG_SIZE)
    plugin_log = plugin_log.substring(plugin_log.length() - (PLUGIN_LOG_SIZE / 2));
  plugin_log += "[" + String(millis() / 1000) + "] " + msg + "\n";
  Serial.printf("[plugin] %s\n", msg);
}

static bool plugin_exec_line(const char *line) {
  String l = String(line);
  l.trim();
  if (l.length() == 0 || l.startsWith("#") || l.startsWith("//"))
    return true;

  if (l.startsWith("start ")) {
    String slug = l.substring(6);
    slug.trim();
    int sp = slug.indexOf(' ');
    String params = "";
    if (sp > 0) {
      params = slug.substring(sp + 1);
      slug = slug.substring(0, sp);
    }
    plugin_log_msg(("start " + slug).c_str());
    bool ok = tool_start(slug.c_str(), params);
    if (!ok) {
      plugin_log_msg(("FAIL: could not start " + slug).c_str());
      plugin_errors++;
    }
    return ok;

  } else if (l.startsWith("stop ")) {
    String slug = l.substring(5);
    slug.trim();
    plugin_log_msg(("stop " + slug).c_str());
    tool_stop(slug.c_str());
    return true;

  } else if (l.startsWith("wait ")) {
    uint32_t ms = l.substring(5).toInt();
    if (ms > 300000)
      ms = 300000;
    plugin_log_msg(("wait " + String(ms) + "ms").c_str());
    vTaskDelay(pdMS_TO_TICKS(ms));
    return true;

  } else if (l.startsWith("set_channel ")) {
    uint8_t ch = l.substring(12).toInt();
    if (ch >= 1 && ch <= 14) {
      esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
      plugin_log_msg(("channel=" + String(ch)).c_str());
    }
    return true;

  } else if (l.startsWith("log ")) {
    plugin_log_msg(l.substring(4).c_str());
    return true;

  } else {
    plugin_log_msg(("unknown command: " + l).c_str());
    plugin_errors++;
    return false;
  }
}

static void plugin_run_task(void *pv) {
  int idx = (int)(intptr_t)pv;
  if (idx < 0 || idx >= plugin_script_count) {
    plugin_running = false;
    plugin_task = nullptr;
    vTaskDelete(nullptr);
    return;
  }

  PluginScript &s = plugin_scripts[idx];
  plugin_current = idx;
  plugin_pc = 0;
  plugin_log_msg(("=== Running: " + String(s.name) + " ===").c_str());

  while (plugin_pc < s.line_count && plugin_running) {
    String line = String(s.lines[plugin_pc]);
    line.trim();

    // Handle loop
    if (line.startsWith("loop ")) {
      int count = line.substring(5).toInt();
      if (count <= 0 || count > 1000)
        count = 1;
      int loop_start = plugin_pc + 1;
      int loop_end = -1;

      // Find matching 'end'
      int depth = 1;
      for (int j = loop_start; j < s.line_count; j++) {
        String jl = String(s.lines[j]);
        jl.trim();
        if (jl.startsWith("loop "))
          depth++;
        if (jl == "end") {
          depth--;
          if (depth == 0) {
            loop_end = j;
            break;
          }
        }
      }
      if (loop_end < 0) {
        plugin_log_msg("ERROR: loop without end");
        plugin_errors++;
        break;
      }

      for (int rep = 0; rep < count && plugin_running; rep++) {
        for (int j = loop_start; j < loop_end && plugin_running; j++) {
          plugin_exec_line(s.lines[j]);
        }
      }
      plugin_pc = loop_end + 1;
      continue;
    }

    // Handle conditionals
    if (line.startsWith("if_running ") || line.startsWith("if_not_running ")) {
      bool negate = line.startsWith("if_not_running ");
      String slug = line.substring(negate ? 15 : 11);
      slug.trim();
      bool is_active = g_active && strcmp(g_active, slug.c_str()) == 0;
      if (negate)
        is_active = !is_active;
      if (is_active && plugin_pc + 1 < s.line_count) {
        plugin_pc++;
        plugin_exec_line(s.lines[plugin_pc]);
      }
      plugin_pc++;
      continue;
    }

    if (line == "end") {
      plugin_pc++;
      continue;
    }

    plugin_exec_line(line.c_str());
    plugin_pc++;
  }

  plugin_exec_count++;
  plugin_log_msg(("=== Done: " + String(s.name) + " ===").c_str());
  plugin_running = false;
  plugin_current = -1;
  plugin_task = nullptr;
  vTaskDelete(nullptr);
}

static bool plugin_start_script(int idx) {
  if (plugin_running)
    return false;
  if (idx < 0 || idx >= plugin_script_count)
    return false;
  plugin_running = true;
  xTaskCreate(plugin_run_task, "plugin", 8192, (void *)(intptr_t)idx, 3, &plugin_task);
  return true;
}

static void plugin_stop_script() {
  plugin_running = false;
}

static bool plugin_save(const char *name, const String &code) {
  int idx = -1;
  for (int i = 0; i < plugin_script_count; i++) {
    if (strcmp(plugin_scripts[i].name, name) == 0) {
      idx = i;
      break;
    }
  }
  if (idx < 0) {
    if (plugin_script_count >= PLUGIN_MAX_SCRIPTS)
      return false;
    idx = plugin_script_count++;
  }

  PluginScript &s = plugin_scripts[idx];
  strncpy(s.name, name, sizeof(s.name) - 1);
  s.name[sizeof(s.name) - 1] = '\0';
  s.line_count = 0;
  s.enabled = true;
  s.autorun = false;

  int start = 0;
  while (start < (int)code.length() && s.line_count < PLUGIN_MAX_LINES) {
    int nl = code.indexOf('\n', start);
    if (nl < 0)
      nl = code.length();
    String line = code.substring(start, nl);
    line.trim();
    if (line.length() > 0 && (int)line.length() < PLUGIN_MAX_LINE_LEN) {
      strncpy(s.lines[s.line_count], line.c_str(), PLUGIN_MAX_LINE_LEN - 1);
      s.lines[s.line_count][PLUGIN_MAX_LINE_LEN - 1] = '\0';
      s.line_count++;
    }
    start = nl + 1;
  }

  // Persist to LittleFS
  String path = "/plugins/" + String(name) + ".txt";
  File f = LittleFS.open(path, "w");
  if (f) {
    f.print(code);
    f.close();
  }

  return true;
}

static bool plugin_delete(const char *name) {
  int idx = -1;
  for (int i = 0; i < plugin_script_count; i++) {
    if (strcmp(plugin_scripts[i].name, name) == 0) {
      idx = i;
      break;
    }
  }
  if (idx < 0)
    return false;

  String path = "/plugins/" + String(name) + ".txt";
  LittleFS.remove(path);

  for (int i = idx; i < plugin_script_count - 1; i++)
    plugin_scripts[i] = plugin_scripts[i + 1];
  plugin_script_count--;
  return true;
}

static void plugin_load_all() {
  if (!LittleFS.exists("/plugins")) {
    LittleFS.mkdir("/plugins");
    return;
  }
  File dir = LittleFS.open("/plugins");
  if (!dir || !dir.isDirectory())
    return;

  File f = dir.openNextFile();
  while (f && plugin_script_count < PLUGIN_MAX_SCRIPTS) {
    String fname = String(f.name());
    if (fname.endsWith(".txt")) {
      String name = fname.substring(0, fname.length() - 4);
      // Strip leading path
      int sl = name.lastIndexOf('/');
      if (sl >= 0)
        name = name.substring(sl + 1);

      String code = f.readString();
      plugin_save(name.c_str(), code);
    }
    f = dir.openNextFile();
  }
  Serial.printf("[plugin] Loaded %d scripts\n", plugin_script_count);
}

static void plugin_routes() {
  extern WebServer server;

  server.on("/api/plugins/list", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    String j =
        "{\"count\":" + String(plugin_script_count) +
        ",\"running\":" + String(plugin_running ? 1 : 0) + ",\"current\":" +
        String(plugin_current >= 0 ? String("\"") + plugin_scripts[plugin_current].name + "\""
                                   : "null") +
        ",\"exec_count\":" + String(plugin_exec_count) + ",\"errors\":" + String(plugin_errors) +
        ",\"scripts\":[";
    for (int i = 0; i < plugin_script_count; i++) {
      if (i)
        j += ",";
      j += "{\"name\":\"" + String(plugin_scripts[i].name) + "\"" +
           ",\"lines\":" + String(plugin_scripts[i].line_count) +
           ",\"enabled\":" + String(plugin_scripts[i].enabled ? 1 : 0) +
           ",\"autorun\":" + String(plugin_scripts[i].autorun ? 1 : 0) + "}";
    }
    j += "]}";
    server.send(200, "application/json", j);
  });

  server.on("/api/plugins/get", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    if (!server.hasArg("name")) {
      server.send(400, "application/json", "{\"ok\":0}");
      return;
    }
    String name = server.arg("name");
    for (int i = 0; i < plugin_script_count; i++) {
      if (name == plugin_scripts[i].name) {
        String code = "";
        for (int j = 0; j < plugin_scripts[i].line_count; j++) {
          if (j)
            code += "\n";
          code += plugin_scripts[i].lines[j];
        }
        server.send(200, "application/json",
                    "{\"ok\":1,\"name\":\"" + name + "\",\"code\":\"" + code + "\"}");
        return;
      }
    }
    server.send(404, "application/json", "{\"ok\":0}");
  });

  server.on("/api/plugins/save", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    if (!server.hasArg("name") || !server.hasArg("code")) {
      server.send(400, "application/json", "{\"ok\":0}");
      return;
    }
    bool ok = plugin_save(server.arg("name").c_str(), server.arg("code"));
    server.send(200, "application/json",
                ok ? "{\"ok\":1}" : "{\"ok\":0,\"error\":\"max scripts\"}");
  });

  server.on("/api/plugins/delete", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    if (!server.hasArg("name")) {
      server.send(400, "application/json", "{\"ok\":0}");
      return;
    }
    bool ok = plugin_delete(server.arg("name").c_str());
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });

  server.on("/api/plugins/run", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    if (!server.hasArg("name")) {
      server.send(400, "application/json", "{\"ok\":0}");
      return;
    }
    String name = server.arg("name");
    for (int i = 0; i < plugin_script_count; i++) {
      if (name == plugin_scripts[i].name) {
        bool ok = plugin_start_script(i);
        server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0,\"error\":\"busy\"}");
        return;
      }
    }
    server.send(404, "application/json", "{\"ok\":0}");
  });

  server.on("/api/plugins/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    plugin_stop_script();
    server.send(200, "application/json", "{\"ok\":1}");
  });

  server.on("/api/plugins/log", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    server.send(200, "text/plain", plugin_log);
  });

  server.on("/api/plugins/upload", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    String body = server.hasArg("plain") ? server.arg("plain") : "";
    if (body.length() == 0) {
      server.send(400, "application/json", "{\"ok\":0}");
      return;
    }
    // First line is the script name
    int nl = body.indexOf('\n');
    if (nl < 0) {
      server.send(400, "application/json", "{\"ok\":0,\"error\":\"need name on first line\"}");
      return;
    }
    String name = body.substring(0, nl);
    name.trim();
    String code = body.substring(nl + 1);
    bool ok = plugin_save(name.c_str(), code);
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });
}
