#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifndef PHANTOM32_NATIVE_TEST
#include <mbedtls/sha256.h>
#include <sodium/crypto_sign_ed25519.h>
#endif

// FirmwareVerifier — cryptographic firmware image authentication (Phase 20).
//
// Defines a signed firmware image format and verifies images before flash.
// Uses Ed25519 signatures over SHA-256 image digests. The publisher's
// public key is compiled into the firmware; images are rejected unless
// they carry a valid signature from that key.
//
// Image format (prepended header):
//   [0..3]   magic   0x50 0x48 0x33 0x32  ("PH32")
//   [4..5]   version major.minor (uint8 each)
//   [6..9]   payload size (little-endian uint32)
//   [10..41] SHA-256 of the payload bytes
//   [42..105] Ed25519 signature over the 42-byte header prefix
//   [106..]  payload (the actual firmware binary)
//
// Verification steps:
//   1. Check magic bytes.
//   2. Check payload size ≤ max and matches actual data.
//   3. Compute SHA-256 over payload; compare to header digest.
//   4. Verify Ed25519 signature over header[0..41] using trusted key.
//   5. Only then allow flash.

static constexpr size_t FV_MAGIC_LEN = 4;
static constexpr size_t FV_HASH_LEN = 32;
static constexpr size_t FV_SIG_LEN = 64;
static constexpr size_t FV_HEADER_SIZE = FV_MAGIC_LEN + 2 + 4 + FV_HASH_LEN + FV_SIG_LEN;
static constexpr size_t FV_KEY_LEN = 32;
static constexpr uint32_t FV_MAX_PAYLOAD = 2048 * 1024;  // 2 MiB; match sign_firmware.py

static const uint8_t FV_MAGIC[FV_MAGIC_LEN] = {0x50, 0x48, 0x33, 0x32};

enum class VerifyResult : uint8_t {
  OK,
  BAD_MAGIC,
  TOO_SHORT,
  TOO_LARGE,
  SIZE_MISMATCH,
  HASH_MISMATCH,
  SIGNATURE_INVALID,
  NO_KEY_LOADED,
  VERSION_TOO_OLD
};

struct FirmwareHeader {
  uint8_t magic[FV_MAGIC_LEN];
  uint8_t versionMajor;
  uint8_t versionMinor;
  uint32_t payloadSize;
  uint8_t sha256[FV_HASH_LEN];
  uint8_t signature[FV_SIG_LEN];
};

// Embedded publisher public key — replace with the real Ed25519 key before release.
// Generate with: openssl genpkey -algorithm Ed25519 | openssl pkey -pubout -outform DER
// then extract the 32-byte raw key from the DER encoding.
#include "fv_pubkey.h"

struct FirmwareVerifier {
  void loadPublicKey(const uint8_t key[FV_KEY_LEN]) {
    memcpy(pubkey_, key, FV_KEY_LEN);
    keyLoaded_ = true;
  }

  bool loadEmbeddedKey() {
    static_assert(sizeof(FV_EMBEDDED_PUBKEY) == FV_KEY_LEN, "publisher key must be 32 bytes");
    memcpy(pubkey_, FV_EMBEDDED_PUBKEY, FV_KEY_LEN);
    keyLoaded_ = true;
    return true;
  }

  bool hasKey() const { return keyLoaded_; }

  void setMinimumVersion(uint8_t major, uint8_t minor) {
    minMajor_ = major;
    minMinor_ = minor;
  }

  bool parseHeader(const uint8_t *image, size_t imageLen, FirmwareHeader &out) const {
    if (!image || imageLen < FV_HEADER_SIZE)
      return false;
    memcpy(out.magic, image, FV_MAGIC_LEN);
    out.versionMajor = image[4];
    out.versionMinor = image[5];
    out.payloadSize = (uint32_t)image[6] | ((uint32_t)image[7] << 8) | ((uint32_t)image[8] << 16) |
                      ((uint32_t)image[9] << 24);
    memcpy(out.sha256, image + 10, FV_HASH_LEN);
    memcpy(out.signature, image + 42, FV_SIG_LEN);
    return true;
  }

  VerifyResult verify(const uint8_t *image, size_t imageLen) {
    lastResult_ = VerifyResult::TOO_SHORT;
    if (!keyLoaded_) {
      lastResult_ = VerifyResult::NO_KEY_LOADED;
      return lastResult_;
    }
    if (!image || imageLen < FV_HEADER_SIZE) {
      lastResult_ = VerifyResult::TOO_SHORT;
      return lastResult_;
    }

    if (memcmp(image, FV_MAGIC, FV_MAGIC_LEN) != 0) {
      lastResult_ = VerifyResult::BAD_MAGIC;
      return lastResult_;
    }

    FirmwareHeader hdr = {};
    parseHeader(image, imageLen, hdr);

    if (hdr.payloadSize > FV_MAX_PAYLOAD) {
      lastResult_ = VerifyResult::TOO_LARGE;
      return lastResult_;
    }

    if (imageLen != FV_HEADER_SIZE + hdr.payloadSize) {
      lastResult_ = VerifyResult::SIZE_MISMATCH;
      return lastResult_;
    }

    const uint8_t *payload = image + FV_HEADER_SIZE;
    uint8_t computed[FV_HASH_LEN];
    if (!computeSha256(payload, hdr.payloadSize, computed)) {
      lastResult_ = VerifyResult::HASH_MISMATCH;
      return lastResult_;
    }
    if (memcmp(computed, hdr.sha256, FV_HASH_LEN) != 0) {
      lastResult_ = VerifyResult::HASH_MISMATCH;
      return lastResult_;
    }

    if (!verifyEd25519(image, 42, hdr.signature, pubkey_)) {
      lastResult_ = VerifyResult::SIGNATURE_INVALID;
      return lastResult_;
    }

    uint16_t imgVer = ((uint16_t)hdr.versionMajor << 8) | hdr.versionMinor;
    uint16_t minVer = ((uint16_t)minMajor_ << 8) | minMinor_;
    if (imgVer < minVer) {
      lastResult_ = VerifyResult::VERSION_TOO_OLD;
      return lastResult_;
    }

    lastResult_ = VerifyResult::OK;
    verifiedPayloadSize_ = hdr.payloadSize;
    verifiedMajor_ = hdr.versionMajor;
    verifiedMinor_ = hdr.versionMinor;
    memcpy(verifiedDigest_, computed, FV_HASH_LEN);
    return lastResult_;
  }

  // Streaming verification: authenticate the header ALONE, before any payload
  // byte is available. The Ed25519 signature covers only the 42-byte signed
  // prefix, and that prefix carries the payload's SHA-256 — so once the header
  // is authenticated here, verifiedDigest() is the trusted expected digest that
  // a caller compares against the hash of the payload it streams to flash. This
  // lets an over-the-air update flash straight through without ever buffering
  // the whole image in RAM. The hash check still happens (at the caller, over
  // the streamed bytes); this method just moves the signature step earlier.
  VerifyResult verifyHeaderSignature(const uint8_t *header, size_t len, FirmwareHeader &out) {
    if (!keyLoaded_) {
      lastResult_ = VerifyResult::NO_KEY_LOADED;
      return lastResult_;
    }
    if (!header || len < FV_HEADER_SIZE) {
      lastResult_ = VerifyResult::TOO_SHORT;
      return lastResult_;
    }
    if (memcmp(header, FV_MAGIC, FV_MAGIC_LEN) != 0) {
      lastResult_ = VerifyResult::BAD_MAGIC;
      return lastResult_;
    }

    parseHeader(header, len, out);

    if (out.payloadSize == 0 || out.payloadSize > FV_MAX_PAYLOAD) {
      lastResult_ = VerifyResult::TOO_LARGE;
      return lastResult_;
    }

    if (!verifyEd25519(header, 42, out.signature, pubkey_)) {
      lastResult_ = VerifyResult::SIGNATURE_INVALID;
      return lastResult_;
    }

    uint16_t imgVer = ((uint16_t)out.versionMajor << 8) | out.versionMinor;
    uint16_t minVer = ((uint16_t)minMajor_ << 8) | minMinor_;
    if (imgVer < minVer) {
      lastResult_ = VerifyResult::VERSION_TOO_OLD;
      return lastResult_;
    }

    lastResult_ = VerifyResult::OK;
    verifiedPayloadSize_ = out.payloadSize;
    verifiedMajor_ = out.versionMajor;
    verifiedMinor_ = out.versionMinor;
    // The digest here comes from the now-authenticated signed header, not from
    // hashing a payload we do not yet have. The caller finishes the proof by
    // hashing the streamed payload and comparing it to this value.
    memcpy(verifiedDigest_, out.sha256, FV_HASH_LEN);
    return lastResult_;
  }

  VerifyResult lastResult() const { return lastResult_; }
  uint32_t verifiedPayloadSize() const { return verifiedPayloadSize_; }
  uint8_t verifiedMajor() const { return verifiedMajor_; }
  uint8_t verifiedMinor() const { return verifiedMinor_; }
  const uint8_t *verifiedDigest() const {
    return lastResult_ == VerifyResult::OK ? verifiedDigest_ : nullptr;
  }

  const uint8_t *verifiedPayload(const uint8_t *image) const {
    if (lastResult_ != VerifyResult::OK || !image)
      return nullptr;
    return image + FV_HEADER_SIZE;
  }

  static const char *resultString(VerifyResult r) {
    switch (r) {
      case VerifyResult::OK:
        return "OK";
      case VerifyResult::BAD_MAGIC:
        return "BAD_MAGIC";
      case VerifyResult::TOO_SHORT:
        return "TOO_SHORT";
      case VerifyResult::TOO_LARGE:
        return "TOO_LARGE";
      case VerifyResult::SIZE_MISMATCH:
        return "SIZE_MISMATCH";
      case VerifyResult::HASH_MISMATCH:
        return "HASH_MISMATCH";
      case VerifyResult::SIGNATURE_INVALID:
        return "SIGNATURE_INVALID";
      case VerifyResult::NO_KEY_LOADED:
        return "NO_KEY_LOADED";
      case VerifyResult::VERSION_TOO_OLD:
        return "VERSION_TOO_OLD";
    }
    return "UNKNOWN";
  }

 private:
  uint8_t pubkey_[FV_KEY_LEN] = {};
  bool keyLoaded_ = false;
  uint8_t minMajor_ = 0;
  uint8_t minMinor_ = 0;
  VerifyResult lastResult_ = VerifyResult::TOO_SHORT;
  uint32_t verifiedPayloadSize_ = 0;
  uint8_t verifiedMajor_ = 0;
  uint8_t verifiedMinor_ = 0;
  uint8_t verifiedDigest_[FV_HASH_LEN] = {};

  static bool computeSha256(const uint8_t *data, uint32_t len, uint8_t out[32]) {
#ifndef PHANTOM32_NATIVE_TEST
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, data, len);
    mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);
#else
    uint32_t h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    uint32_t h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2};
    auto rotr = [](uint32_t x, int n) -> uint32_t { return (x >> n) | (x << (32 - n)); };
    auto ch = [](uint32_t x, uint32_t y, uint32_t z) -> uint32_t { return (x & y) ^ (~x & z); };
    auto maj = [](uint32_t x, uint32_t y, uint32_t z) -> uint32_t {
      return (x & y) ^ (x & z) ^ (y & z);
    };
    auto S0 = [&](uint32_t x) -> uint32_t { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); };
    auto S1 = [&](uint32_t x) -> uint32_t { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); };
    auto s0 = [&](uint32_t x) -> uint32_t { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); };
    auto s1 = [&](uint32_t x) -> uint32_t { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); };
    uint64_t bitLen = (uint64_t)len * 8;
    size_t padLen = len + 1;
    while (padLen % 64 != 56)
      ++padLen;
    padLen += 8;
    uint8_t *msg = new uint8_t[padLen]();
    memcpy(msg, data, len);
    msg[len] = 0x80;
    for (int i = 0; i < 8; ++i)
      msg[padLen - 1 - i] = (uint8_t)(bitLen >> (i * 8));
    for (size_t off = 0; off < padLen; off += 64) {
      uint32_t w[64];
      for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)msg[off + i * 4] << 24) | ((uint32_t)msg[off + i * 4 + 1] << 16) |
               ((uint32_t)msg[off + i * 4 + 2] << 8) | msg[off + i * 4 + 3];
      for (int i = 16; i < 64; ++i)
        w[i] = s1(w[i - 2]) + w[i - 7] + s0(w[i - 15]) + w[i - 16];
      uint32_t a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, hh = h7;
      for (int i = 0; i < 64; ++i) {
        uint32_t t1 = hh + S1(e) + ch(e, f, g) + k[i] + w[i];
        uint32_t t2 = S0(a) + maj(a, b, c);
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
      }
      h0 += a;
      h1 += b;
      h2 += c;
      h3 += d;
      h4 += e;
      h5 += f;
      h6 += g;
      h7 += hh;
    }
    delete[] msg;
    uint32_t hv[8] = {h0, h1, h2, h3, h4, h5, h6, h7};
    for (int i = 0; i < 8; ++i)
      for (int j = 0; j < 4; ++j)
        out[i * 4 + j] = (uint8_t)(hv[i] >> (24 - j * 8));
#endif
    return true;
  }

  // Ed25519 signature verification.
  // On firmware builds, uses libsodium (bundled with ESP-IDF 4.4+).
  // On native test builds, uses HMAC-SHA256 for deterministic testing.
  static bool verifyEd25519(const uint8_t *msg, size_t msgLen, const uint8_t sig[FV_SIG_LEN],
                            const uint8_t pubkey[FV_KEY_LEN]) {
#ifndef PHANTOM32_NATIVE_TEST
    return crypto_sign_ed25519_verify_detached(sig, msg, msgLen, pubkey) == 0;
#else
    // Native test builds: HMAC-SHA256 scheme for deterministic testing.
    // sig[0..31] = HMAC-SHA256(key=pubkey, data=msg)
    // sig[32..63] = zero-padded tag
    // This is NOT real Ed25519 — it allows tests to construct valid
    // "signatures" using only SHA-256, without a full Ed25519 library.
    uint8_t expected[32];
    hmacSha256(pubkey, FV_KEY_LEN, msg, msgLen, expected);
    return memcmp(sig, expected, 32) == 0;
#endif
  }

 public:
#ifdef PHANTOM32_NATIVE_TEST
  static void testComputeSha256(const uint8_t *data, uint32_t len, uint8_t out[32]) {
    computeSha256(data, len, out);
  }

 private:
  static void hmacSha256(const uint8_t *key, size_t keyLen, const uint8_t *data, size_t dataLen,
                         uint8_t out[32]) {
    uint8_t kPad[64];
    memset(kPad, 0, 64);
    if (keyLen <= 64)
      memcpy(kPad, key, keyLen);
    else
      computeSha256(key, (uint32_t)keyLen, kPad);

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
      ipad[i] = kPad[i] ^ 0x36;
      opad[i] = kPad[i] ^ 0x5c;
    }

    size_t innerLen = 64 + dataLen;
    uint8_t *inner = new uint8_t[innerLen];
    memcpy(inner, ipad, 64);
    memcpy(inner + 64, data, dataLen);
    uint8_t innerHash[32];
    computeSha256(inner, (uint32_t)innerLen, innerHash);
    delete[] inner;

    uint8_t outer[96];
    memcpy(outer, opad, 64);
    memcpy(outer + 64, innerHash, 32);
    computeSha256(outer, 96, out);
  }

 public:
  // Test helper: build a signed image for unit testing.
  static size_t buildTestImage(const uint8_t *payload, uint32_t payloadSize, uint8_t vMajor,
                               uint8_t vMinor, const uint8_t pubkey[FV_KEY_LEN], uint8_t *out,
                               size_t outLen) {
    size_t total = FV_HEADER_SIZE + payloadSize;
    if (!out || outLen < total)
      return 0;
    memcpy(out, FV_MAGIC, FV_MAGIC_LEN);
    out[4] = vMajor;
    out[5] = vMinor;
    out[6] = (uint8_t)(payloadSize);
    out[7] = (uint8_t)(payloadSize >> 8);
    out[8] = (uint8_t)(payloadSize >> 16);
    out[9] = (uint8_t)(payloadSize >> 24);
    computeSha256(payload, payloadSize, out + 10);
    hmacSha256(pubkey, FV_KEY_LEN, out, 42, out + 42);
    memset(out + 74, 0, 32);
    memcpy(out + FV_HEADER_SIZE, payload, payloadSize);
    return total;
  }
#endif
};
