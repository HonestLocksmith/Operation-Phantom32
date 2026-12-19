#pragma once
// WebServer.h — native-test HAL shim (ADR-004/010).
// A no-op WebServer whose route registrations are accepted and ignored, with
// light introspection of the last send() so route handlers can be unit-tested.
#include <Arduino.h>

enum HTTPMethod { HTTP_ANY, HTTP_GET, HTTP_POST, HTTP_PUT, HTTP_PATCH, HTTP_DELETE, HTTP_OPTIONS };

class WebServer {
 public:
  explicit WebServer(int port = 80) { (void)port; }

  template <typename F>
  void on(const char *uri, F fn) {
    (void)uri;
    (void)fn;
  }
  template <typename F>
  void on(const char *uri, HTTPMethod m, F fn) {
    (void)uri;
    (void)m;
    (void)fn;
  }

  void send(int code, const char *ctype, const String &body) {
    last_code = code;
    last_type = ctype ? ctype : "";
    last_body = body;
  }
  void send(int code, const char *ctype, const char *body) { send(code, ctype, String(body)); }
  void send_P(int code, const char *ctype, const char *body) { send(code, ctype, String(body)); }

  String arg(const char *name) {
    (void)name;
    return String();
  }
  String arg(int i) {
    (void)i;
    return String();
  }
  String argName(int i) {
    (void)i;
    return String();
  }
  bool hasArg(const char *name) {
    (void)name;
    return false;
  }
  int args() { return 0; }
  String uri() { return String(); }
  HTTPMethod method() { return HTTP_GET; }

  // Test introspection of the most recent response.
  int last_code = 0;
  String last_type;
  String last_body;
};
