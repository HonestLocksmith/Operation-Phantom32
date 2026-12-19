// plugin_engine.cpp — Plugin engine (ADR-009 translation unit).
#include "plugin_engine.h"
#include "auth_manager.h"
#include "module.h"
#include <LittleFS.h>
#include <esp_wifi.h>  // esp_wifi_set_channel

// Lightweight plugin/scripting engine for user-defined automation
// Scripts live on LittleFS (/plugins/*.txt) and are loaded into RAM only when
// running, keeping static DRAM usage near zero.

static constexpr int PLUGIN_MAX_SCRIPTS = 8;
static constexpr int PLUGIN_RUN_MAX_LINES = 32;
static constexpr int PLUGIN_RUN_MAX_LINE = 96;

struct PluginMeta {
  char name[32];
  int line_count;
  bool enabled;
};

static PluginMeta *plugin_meta = nullptr;
static int plugin_script_count = 0;

static void plugin_meta_ensure() {
  if (!plugin_meta)
    plugin_meta = (PluginMeta *)calloc(PLUGIN_MAX_SCRIPTS, sizeof(PluginMeta));
}
static bool plugin_running = false;
static int plugin_current = -1;
static String *plugin_log = nullptr;
static TaskHandle_t plugin_task = nullptr;
static uint32_t plugin_exec_count = 0;
static uint32_t plugin_errors = 0;

static void plugin_log_msg(const char *msg) {
  if (!plugin_log)
    plugin_log = new String();
  if (plugin_log->length() > 2048)
    *plugin_log = plugin_log->substring(plugin_log->length() - 1024);
  *plugin_log += "[" + String(millis() / 1000) + "] " + msg + "\n";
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
    plugin_log_msg(("unknown: " + l).c_str());
    plugin_errors++;
    return false;
  }
}

// Load script from flash into heap-allocated line buffer for execution
static void plugin_run_task(void *pv) {
  int idx = (int)(intptr_t)pv;
  if (idx < 0 || idx >= plugin_script_count) {
    plugin_running = false;
    plugin_task = nullptr;
    vTaskDelete(nullptr);
    return;
  }

  plugin_current = idx;
  plugin_log_msg(("=== Running: " + String(plugin_meta[idx].name) + " ===").c_str());

  // Load script from flash
  String path = "/plugins/" + String(plugin_meta[idx].name) + ".txt";
  File f = LittleFS.open(path, "r");
  if (!f) {
    plugin_log_msg("ERROR: cannot open script file");
    plugin_running = false;
    plugin_current = -1;
    plugin_task = nullptr;
    vTaskDelete(nullptr);
    return;
  }

  // Read lines into temp heap buffer (flat array, indexed by line * stride)
  char *linesbuf = (char *)malloc(PLUGIN_RUN_MAX_LINES * PLUGIN_RUN_MAX_LINE);
  if (!linesbuf) {
    f.close();
    plugin_log_msg("ERROR: out of memory");
    plugin_running = false;
    plugin_current = -1;
    plugin_task = nullptr;
    vTaskDelete(nullptr);
    return;
  }

  auto L = [&](int i) -> char * { return linesbuf + i * PLUGIN_RUN_MAX_LINE; };

  int lc = 0;
  while (f.available() && lc < PLUGIN_RUN_MAX_LINES) {
    String line = f.readStringUntil('\n');
    line.trim();
    if (line.length() > 0 && (int)line.length() < PLUGIN_RUN_MAX_LINE) {
      strncpy(L(lc), line.c_str(), PLUGIN_RUN_MAX_LINE - 1);
      L(lc)[PLUGIN_RUN_MAX_LINE - 1] = '\0';
      lc++;
    }
  }
  f.close();

  int pc = 0;
  while (pc < lc && plugin_running) {
    String line = String(L(pc));
    line.trim();

    if (line.startsWith("loop ")) {
      int count = line.substring(5).toInt();
      if (count <= 0 || count > 1000)
        count = 1;
      int ls = pc + 1;
      int le = -1;
      int depth = 1;
      for (int j = ls; j < lc; j++) {
        String jl = String(L(j));
        jl.trim();
        if (jl.startsWith("loop "))
          depth++;
        if (jl == "end") {
          if (--depth == 0) {
            le = j;
            break;
          }
        }
      }
      if (le < 0) {
        plugin_log_msg("ERROR: loop without end");
        plugin_errors++;
        break;
      }
      for (int rep = 0; rep < count && plugin_running; rep++)
        for (int j = ls; j < le && plugin_running; j++)
          plugin_exec_line(L(j));
      pc = le + 1;
      continue;
    }

    if (line.startsWith("if_running ") || line.startsWith("if_not_running ")) {
      bool neg = line.startsWith("if_not_running ");
      String slug = line.substring(neg ? 15 : 11);
      slug.trim();
      bool active = g_active && strcmp(g_active, slug.c_str()) == 0;
      if (neg)
        active = !active;
      if (active && pc + 1 < lc) {
        pc++;
        plugin_exec_line(L(pc));
      }
      pc++;
      continue;
    }

    if (line == "end") {
      pc++;
      continue;
    }

    plugin_exec_line(line.c_str());
    pc++;
  }

  free(linesbuf);
  plugin_exec_count++;
  plugin_log_msg(("=== Done: " + String(plugin_meta[idx].name) + " ===").c_str());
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
  plugin_meta_ensure();
  if (!plugin_meta)
    return false;
  int idx = -1;
  for (int i = 0; i < plugin_script_count; i++) {
    if (strcmp(plugin_meta[i].name, name) == 0) {
      idx = i;
      break;
    }
  }
  if (idx < 0) {
    if (plugin_script_count >= PLUGIN_MAX_SCRIPTS)
      return false;
    idx = plugin_script_count++;
  }

  strncpy(plugin_meta[idx].name, name, sizeof(plugin_meta[idx].name) - 1);
  plugin_meta[idx].name[sizeof(plugin_meta[idx].name) - 1] = '\0';
  plugin_meta[idx].enabled = true;

  // Count lines
  int lc = 0;
  int pos = 0;
  while (pos < (int)code.length()) {
    int nl = code.indexOf('\n', pos);
    if (nl < 0)
      nl = code.length();
    if (nl - pos > 0)
      lc++;
    pos = nl + 1;
  }
  plugin_meta[idx].line_count = lc;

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
    if (strcmp(plugin_meta[i].name, name) == 0) {
      idx = i;
      break;
    }
  }
  if (idx < 0)
    return false;

  String path = "/plugins/" + String(name) + ".txt";
  LittleFS.remove(path);

  for (int i = idx; i < plugin_script_count - 1; i++)
    plugin_meta[i] = plugin_meta[i + 1];
  plugin_script_count--;
  return true;
}

void plugin_load_all() {
  plugin_meta_ensure();
  if (!plugin_meta)
    return;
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
      int sl = name.lastIndexOf('/');
      if (sl >= 0)
        name = name.substring(sl + 1);

      if (plugin_script_count < PLUGIN_MAX_SCRIPTS) {
        int idx = plugin_script_count++;
        strncpy(plugin_meta[idx].name, name.c_str(), 31);
        plugin_meta[idx].name[31] = '\0';
        plugin_meta[idx].enabled = true;
        plugin_meta[idx].line_count = 0;
        while (f.available()) {
          f.readStringUntil('\n');
          plugin_meta[idx].line_count++;
        }
      }
    }
    f = dir.openNextFile();
  }
  Serial.printf("[plugin] Loaded %d scripts\n", plugin_script_count);
}

void plugin_routes() {
  extern WebServer server;

  server.on("/api/plugins/list", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    String j = "{\"count\":" + String(plugin_script_count) +
               ",\"running\":" + String(plugin_running ? 1 : 0) + ",\"current\":" +
               String(plugin_current >= 0 ? String("\"") + plugin_meta[plugin_current].name + "\""
                                          : "null") +
               ",\"exec_count\":" + String(plugin_exec_count) +
               ",\"errors\":" + String(plugin_errors) + ",\"scripts\":[";
    for (int i = 0; i < plugin_script_count; i++) {
      if (i)
        j += ",";
      j += "{\"name\":\"" + String(plugin_meta[i].name) +
           "\",\"lines\":" + String(plugin_meta[i].line_count) +
           ",\"enabled\":" + String(plugin_meta[i].enabled ? 1 : 0) + "}";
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
    String path = "/plugins/" + server.arg("name") + ".txt";
    File f = LittleFS.open(path, "r");
    if (!f) {
      server.send(404, "application/json", "{\"ok\":0}");
      return;
    }
    String code = f.readString();
    f.close();
    server.send(200, "application/json",
                "{\"ok\":1,\"name\":\"" + server.arg("name") + "\",\"code\":\"" + code + "\"}");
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
      if (name == plugin_meta[i].name) {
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
    server.send(200, "text/plain", plugin_log ? *plugin_log : String());
  });

  server.on("/api/plugins/upload", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    String body = server.hasArg("plain") ? server.arg("plain") : "";
    if (body.length() == 0) {
      server.send(400, "application/json", "{\"ok\":0}");
      return;
    }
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
