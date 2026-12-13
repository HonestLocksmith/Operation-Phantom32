#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// RouteRegistry — centralized route-security declarations.
//
// Every HTTP endpoint registers itself with security metadata:
//   - Authentication requirement (none, session, apikey, either)
//   - CSRF protection required (for state-changing POST/PUT/DELETE)
//   - Rate limiting policy
//   - Input validation descriptor
//   - Required permissions
//
// The registry enforces policy at registration time and provides
// lookup for middleware, audit, and automated testing.

#ifdef PHANTOM32_LITE
static constexpr size_t RR_MAX_ROUTES = 34;
static constexpr size_t RR_PATH_LEN = 40;
static constexpr size_t RR_DESC_LEN = 1;
#else
static constexpr size_t RR_MAX_ROUTES = 48;
static constexpr size_t RR_PATH_LEN = 48;
static constexpr size_t RR_DESC_LEN = 64;
#endif

enum class AuthLevel : uint8_t { NONE, SESSION, APIKEY, SESSION_OR_APIKEY };

enum class HttpMethod : uint8_t { GET, POST, PUT, DELETE_METHOD, ANY };

enum class RateLimitTier : uint8_t { NONE, RL_LOW, RL_MEDIUM, RL_HIGH };

struct RoutePolicy {
  char path[RR_PATH_LEN];
  HttpMethod method;
  AuthLevel auth;
  bool csrfRequired;
  RateLimitTier rateLimit;
  uint16_t rateLimitPerMinute;
  char description[RR_DESC_LEN];
  bool inputValidation;
  bool valid;
};

struct RegistryStats {
  size_t totalRoutes;
  size_t publicRoutes;
  size_t protectedRoutes;
  size_t csrfRoutes;
  size_t rateLimitedRoutes;
};

class RouteRegistry {
 public:
  bool registerRoute(const char *path, HttpMethod method, AuthLevel auth, bool csrfRequired = false,
                     RateLimitTier rateLimit = RateLimitTier::NONE, uint16_t rateLimitPerMinute = 0,
                     const char *description = nullptr, bool inputValidation = false) {
    if (!path || !path[0])
      return false;
    if (strlen(path) >= RR_PATH_LEN)
      return false;

    // Check for duplicate
    for (size_t i = 0; i < count_; ++i) {
      if (strncmp(routes_[i].path, path, RR_PATH_LEN - 1) == 0 && routes_[i].method == method)
        return false;
    }

    if (count_ >= RR_MAX_ROUTES)
      return false;

    RoutePolicy &r = routes_[count_++];
    memset(&r, 0, sizeof(r));
    strncpy(r.path, path, RR_PATH_LEN - 1);
    r.method = method;
    r.auth = auth;
    r.csrfRequired = csrfRequired;
    r.rateLimit = rateLimit;
    r.rateLimitPerMinute = rateLimitPerMinute;
    r.inputValidation = inputValidation;
#ifdef PHANTOM32_LITE
    r.description[0] = '\0';  // descriptions disabled in LITE (RR_DESC_LEN == 1)
#else
    if (description) {
      strncpy(r.description, description, RR_DESC_LEN - 1);
      r.description[RR_DESC_LEN - 1] = '\0';  // strncpy may not null-terminate
    }
#endif
    r.valid = true;

    // Enforce: POST/PUT/DELETE with auth should require CSRF
    if ((method == HttpMethod::POST || method == HttpMethod::PUT ||
         method == HttpMethod::DELETE_METHOD) &&
        auth != AuthLevel::NONE && !csrfRequired) {
      ++warnings_;
    }

    return true;
  }

  const RoutePolicy *lookup(const char *path, HttpMethod method) const {
    if (!path)
      return nullptr;
    for (size_t i = 0; i < count_; ++i) {
      if (!routes_[i].valid)
        continue;
      if (strncmp(routes_[i].path, path, RR_PATH_LEN - 1) != 0)
        continue;
      if (routes_[i].method == method || routes_[i].method == HttpMethod::ANY)
        return &routes_[i];
    }
    return nullptr;
  }

  bool requiresAuth(const char *path, HttpMethod method) const {
    const RoutePolicy *r = lookup(path, method);
    return r && r->auth != AuthLevel::NONE;
  }

  bool requiresCsrf(const char *path, HttpMethod method) const {
    const RoutePolicy *r = lookup(path, method);
    return r && r->csrfRequired;
  }

  bool isRateLimited(const char *path, HttpMethod method) const {
    const RoutePolicy *r = lookup(path, method);
    return r && r->rateLimit != RateLimitTier::NONE;
  }

  RegistryStats stats() const {
    RegistryStats s = {};
    s.totalRoutes = count_;
    for (size_t i = 0; i < count_; ++i) {
      if (!routes_[i].valid)
        continue;
      if (routes_[i].auth == AuthLevel::NONE)
        ++s.publicRoutes;
      else
        ++s.protectedRoutes;
      if (routes_[i].csrfRequired)
        ++s.csrfRoutes;
      if (routes_[i].rateLimit != RateLimitTier::NONE)
        ++s.rateLimitedRoutes;
    }
    return s;
  }

  size_t routeCount() const { return count_; }
  uint32_t warnings() const { return warnings_; }

  const RoutePolicy *routeAt(size_t i) const {
    return (i < count_ && routes_[i].valid) ? &routes_[i] : nullptr;
  }

  // Audit: find routes missing CSRF on state-changing methods.
  size_t auditMissingCsrf(const RoutePolicy **out, size_t maxOut) const {
    size_t n = 0;
    for (size_t i = 0; i < count_ && n < maxOut; ++i) {
      if (!routes_[i].valid)
        continue;
      if ((routes_[i].method == HttpMethod::POST || routes_[i].method == HttpMethod::PUT ||
           routes_[i].method == HttpMethod::DELETE_METHOD) &&
          routes_[i].auth != AuthLevel::NONE && !routes_[i].csrfRequired) {
        out[n++] = &routes_[i];
      }
    }
    return n;
  }

  // Audit: find routes without rate limiting.
  size_t auditNoRateLimit(const RoutePolicy **out, size_t maxOut) const {
    size_t n = 0;
    for (size_t i = 0; i < count_ && n < maxOut; ++i) {
      if (!routes_[i].valid)
        continue;
      if (routes_[i].rateLimit == RateLimitTier::NONE) {
        out[n++] = &routes_[i];
      }
    }
    return n;
  }

  enum class PolicyResult : uint8_t {
    ALLOW,
    DENY_AUTH,
    DENY_CSRF,
    DENY_RATE_LIMIT,
    DENY_INPUT,
    UNKNOWN_ROUTE
  };

  using AuthCheckFn = bool (*)();
  using CsrfCheckFn = bool (*)();
  using RateLimitCheckFn = bool (*)(uint16_t perMinute);
  using InputValidationCheckFn = bool (*)(const char *path);

  void setEnforcementCallbacks(AuthCheckFn authFn, CsrfCheckFn csrfFn,
                               RateLimitCheckFn rlFn = nullptr,
                               InputValidationCheckFn ivFn = nullptr) {
    authCheckFn_ = authFn;
    csrfCheckFn_ = csrfFn;
    rateLimitCheckFn_ = rlFn;
    inputValidationCheckFn_ = ivFn;
  }

  PolicyResult enforcePolicy(const char *path, HttpMethod method) const {
    const RoutePolicy *policy = lookup(path, method);
    if (!policy)
      return PolicyResult::UNKNOWN_ROUTE;
    if (policy->auth != AuthLevel::NONE) {
      if (!authCheckFn_ || !authCheckFn_())
        return PolicyResult::DENY_AUTH;
    }
    if (policy->csrfRequired) {
      if (!csrfCheckFn_ || !csrfCheckFn_())
        return PolicyResult::DENY_CSRF;
    }
    if (policy->rateLimit != RateLimitTier::NONE) {
      if (!rateLimitCheckFn_ || !rateLimitCheckFn_(policy->rateLimitPerMinute))
        return PolicyResult::DENY_RATE_LIMIT;
    }
    if (policy->inputValidation) {
      if (!inputValidationCheckFn_ || !inputValidationCheckFn_(path))
        return PolicyResult::DENY_INPUT;
    }
    return PolicyResult::ALLOW;
  }

  // Export as JSON to a buffer.
  size_t exportJson(char *buf, size_t bufLen) const {
    if (!buf || bufLen < 16)
      return 0;
    size_t pos = 0;
    auto append = [&](const char *s) {
      while (*s && pos + 1 < bufLen)
        buf[pos++] = *s++;
    };
    auto appendJsonStr = [&](const char *s) {
      append("\"");
      while (*s && pos + 3 < bufLen) {
        char c = *s++;
        if (c == '"' || c == '\\') {
          buf[pos++] = '\\';
          buf[pos++] = c;
        } else if ((uint8_t)c < 0x20) {
          char esc[8];
          snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)(uint8_t)c);
          for (const char *e = esc; *e && pos + 1 < bufLen;)
            buf[pos++] = *e++;
        } else {
          buf[pos++] = c;
        }
      }
      append("\"");
    };
    append("{\"routes\":[");
    bool first = true;
    for (size_t i = 0; i < count_; ++i) {
      if (!routes_[i].valid)
        continue;
      if (!first)
        append(",");
      first = false;
      append("{\"path\":");
      appendJsonStr(routes_[i].path);
      char tmp[64];
      snprintf(tmp, sizeof(tmp), ",\"method\":%u,\"auth\":%u,\"csrf\":%s,\"rateLimit\":%u}",
               (unsigned)routes_[i].method, (unsigned)routes_[i].auth,
               routes_[i].csrfRequired ? "true" : "false", (unsigned)routes_[i].rateLimit);
      append(tmp);
    }
    append("]}");
    buf[pos] = '\0';
    return pos;
  }

 private:
  RoutePolicy routes_[RR_MAX_ROUTES] = {};
  size_t count_ = 0;
  uint32_t warnings_ = 0;
  AuthCheckFn authCheckFn_ = nullptr;
  CsrfCheckFn csrfCheckFn_ = nullptr;
  RateLimitCheckFn rateLimitCheckFn_ = nullptr;
  InputValidationCheckFn inputValidationCheckFn_ = nullptr;
};
