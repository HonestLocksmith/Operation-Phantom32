// test_firmware_verifier.cpp — Tests for FirmwareVerifier.

#include <stdio.h>
#include <string.h>

#ifndef PHANTOM32_NATIVE_TEST
#define PHANTOM32_NATIVE_TEST
#endif
#include "../../src/core/FirmwareVerifier.h"
#include <unity.h>

static const uint8_t TEST_KEY[FV_KEY_LEN] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20};

static const uint8_t WRONG_KEY[FV_KEY_LEN] = {
    0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0,
    0xef, 0xee, 0xed, 0xec, 0xeb, 0xea, 0xe9, 0xe8, 0xe7, 0xe6, 0xe5, 0xe4, 0xe3, 0xe2, 0xe1, 0xe0};

static const uint8_t SAMPLE_PAYLOAD[] = {0xE9, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                         0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e};

void setUp(void) {}
void tearDown(void) {}

// ── Key management ──

void test_no_key_loaded(void) {
  FirmwareVerifier v;
  TEST_ASSERT_FALSE(v.hasKey());
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0,
                                                TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_EQUAL(VerifyResult::NO_KEY_LOADED, v.verify(buf, len));
}

void test_load_key(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  TEST_ASSERT_TRUE(v.hasKey());
}

// ── Valid image ──

void test_valid_image_passes(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 3, 7,
                                                TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_GREATER_THAN(0, len);
  VerifyResult r = v.verify(buf, len);
  TEST_ASSERT_EQUAL(VerifyResult::OK, r);
  TEST_ASSERT_EQUAL_UINT32(sizeof(SAMPLE_PAYLOAD), v.verifiedPayloadSize());
  TEST_ASSERT_EQUAL_UINT8(3, v.verifiedMajor());
  TEST_ASSERT_EQUAL_UINT8(7, v.verifiedMinor());
}

void test_verified_payload_pointer(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0,
                                                TEST_KEY, buf, sizeof(buf));
  v.verify(buf, len);
  const uint8_t *p = v.verifiedPayload(buf);
  TEST_ASSERT_NOT_NULL(p);
  TEST_ASSERT_EQUAL_MEMORY(SAMPLE_PAYLOAD, p, sizeof(SAMPLE_PAYLOAD));
}

void test_payload_null_before_verify(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  TEST_ASSERT_NULL(v.verifiedPayload(buf));
}

// ── Bad magic ──

void test_bad_magic(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0,
                                                TEST_KEY, buf, sizeof(buf));
  buf[0] = 0xFF;
  TEST_ASSERT_EQUAL(VerifyResult::BAD_MAGIC, v.verify(buf, len));
}

// ── Too short ──

void test_too_short_null(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  TEST_ASSERT_EQUAL(VerifyResult::TOO_SHORT, v.verify(nullptr, 0));
}

void test_too_short_small(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[10] = {};
  TEST_ASSERT_EQUAL(VerifyResult::TOO_SHORT, v.verify(buf, sizeof(buf)));
}

// ── Too large ──

void test_too_large_payload(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[FV_HEADER_SIZE + 4];
  memset(buf, 0, sizeof(buf));
  memcpy(buf, FV_MAGIC, FV_MAGIC_LEN);
  uint32_t bigSize = FV_MAX_PAYLOAD + 1;
  buf[6] = (uint8_t)(bigSize);
  buf[7] = (uint8_t)(bigSize >> 8);
  buf[8] = (uint8_t)(bigSize >> 16);
  buf[9] = (uint8_t)(bigSize >> 24);
  TEST_ASSERT_EQUAL(VerifyResult::TOO_LARGE, v.verify(buf, sizeof(buf)));
}

// ── Size mismatch ──

void test_size_mismatch(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0, TEST_KEY, buf,
                                   sizeof(buf));
  // Truncate the image so payload is incomplete
  TEST_ASSERT_EQUAL(VerifyResult::SIZE_MISMATCH, v.verify(buf, FV_HEADER_SIZE + 2));
}

// ── Hash mismatch ──

void test_hash_mismatch(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0,
                                                TEST_KEY, buf, sizeof(buf));
  // Corrupt one byte of the payload
  buf[FV_HEADER_SIZE + 3] ^= 0xFF;
  TEST_ASSERT_EQUAL(VerifyResult::HASH_MISMATCH, v.verify(buf, len));
}

// ── Signature invalid ──

void test_wrong_key_rejects(void) {
  FirmwareVerifier v;
  v.loadPublicKey(WRONG_KEY);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0,
                                                TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_EQUAL(VerifyResult::SIGNATURE_INVALID, v.verify(buf, len));
}

void test_corrupted_signature(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0,
                                                TEST_KEY, buf, sizeof(buf));
  buf[42] ^= 0xFF;
  TEST_ASSERT_EQUAL(VerifyResult::SIGNATURE_INVALID, v.verify(buf, len));
}

void test_tampered_header_fails_signature(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0,
                                                TEST_KEY, buf, sizeof(buf));
  // Tamper with version field (covered by signature)
  buf[4] = 99;
  TEST_ASSERT_EQUAL(VerifyResult::SIGNATURE_INVALID, v.verify(buf, len));
}

// ── Header parsing ──

void test_parse_header(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 2, 5,
                                                TEST_KEY, buf, sizeof(buf));
  FirmwareHeader hdr = {};
  TEST_ASSERT_TRUE(v.parseHeader(buf, len, hdr));
  TEST_ASSERT_EQUAL_UINT8(2, hdr.versionMajor);
  TEST_ASSERT_EQUAL_UINT8(5, hdr.versionMinor);
  TEST_ASSERT_EQUAL_UINT32(sizeof(SAMPLE_PAYLOAD), hdr.payloadSize);
}

void test_parse_header_too_short(void) {
  FirmwareVerifier v;
  FirmwareHeader hdr = {};
  uint8_t buf[10] = {};
  TEST_ASSERT_FALSE(v.parseHeader(buf, sizeof(buf), hdr));
}

// ── Result strings ──

void test_result_strings(void) {
  TEST_ASSERT_EQUAL_STRING("OK", FirmwareVerifier::resultString(VerifyResult::OK));
  TEST_ASSERT_EQUAL_STRING("BAD_MAGIC", FirmwareVerifier::resultString(VerifyResult::BAD_MAGIC));
  TEST_ASSERT_EQUAL_STRING("HASH_MISMATCH",
                           FirmwareVerifier::resultString(VerifyResult::HASH_MISMATCH));
  TEST_ASSERT_EQUAL_STRING("SIGNATURE_INVALID",
                           FirmwareVerifier::resultString(VerifyResult::SIGNATURE_INVALID));
  TEST_ASSERT_EQUAL_STRING("NO_KEY_LOADED",
                           FirmwareVerifier::resultString(VerifyResult::NO_KEY_LOADED));
}

// ── SHA-256 known-answer tests (NIST FIPS 180-4 vectors) ──

void test_sha256_empty_string(void) {
  uint8_t out[32];
  FirmwareVerifier::testComputeSha256((const uint8_t *)"", 0, out);
  static const uint8_t expected[32] = {0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
                                       0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
                                       0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
                                       0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
  TEST_ASSERT_EQUAL_MEMORY(expected, out, 32);
}

void test_sha256_abc(void) {
  uint8_t out[32];
  FirmwareVerifier::testComputeSha256((const uint8_t *)"abc", 3, out);
  static const uint8_t expected[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                                       0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                                       0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                                       0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
  TEST_ASSERT_EQUAL_MEMORY(expected, out, 32);
}

void test_sha256_448bit(void) {
  uint8_t out[32];
  const char *msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  FirmwareVerifier::testComputeSha256((const uint8_t *)msg, strlen(msg), out);
  static const uint8_t expected[32] = {0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8,
                                       0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
                                       0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67,
                                       0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1};
  TEST_ASSERT_EQUAL_MEMORY(expected, out, 32);
}

// ── Signature verification with multiple key/payload combinations ──

void test_different_payloads_different_signatures(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t payload_a[] = {0xAA, 0xBB, 0xCC, 0xDD};
  uint8_t payload_b[] = {0x11, 0x22, 0x33, 0x44};
  uint8_t buf_a[256], buf_b[256];
  size_t len_a =
      FirmwareVerifier::buildTestImage(payload_a, sizeof(payload_a), 1, 0, TEST_KEY, buf_a, 256);
  size_t len_b =
      FirmwareVerifier::buildTestImage(payload_b, sizeof(payload_b), 1, 0, TEST_KEY, buf_b, 256);
  TEST_ASSERT_EQUAL(VerifyResult::OK, v.verify(buf_a, len_a));
  TEST_ASSERT_EQUAL(VerifyResult::OK, v.verify(buf_b, len_b));
  TEST_ASSERT_FALSE(memcmp(buf_a + 42, buf_b + 42, FV_SIG_LEN) == 0);
}

void test_same_payload_different_keys_reject(void) {
  uint8_t payload[] = {0x01, 0x02, 0x03};
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(payload, sizeof(payload), 1, 0, TEST_KEY, buf, 256);
  FirmwareVerifier v;
  v.loadPublicKey(WRONG_KEY);
  TEST_ASSERT_EQUAL(VerifyResult::SIGNATURE_INVALID, v.verify(buf, len));
}

void test_zero_key_rejects_nonzero_signed(void) {
  uint8_t zero_key[FV_KEY_LEN] = {};
  uint8_t payload[] = {0xDE, 0xAD};
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(payload, sizeof(payload), 1, 0, TEST_KEY, buf, 256);
  FirmwareVerifier v;
  v.loadPublicKey(zero_key);
  TEST_ASSERT_EQUAL(VerifyResult::SIGNATURE_INVALID, v.verify(buf, len));
}

// ── Build test image edge cases ──

void test_build_image_buffer_too_small(void) {
  uint8_t buf[10];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0,
                                                TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_EQUAL(0, len);
}

void test_empty_payload(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t empty = 0;
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(&empty, 0, 1, 0, TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_EQUAL(FV_HEADER_SIZE, len);
  TEST_ASSERT_EQUAL(VerifyResult::OK, v.verify(buf, len));
  TEST_ASSERT_EQUAL_UINT32(0, v.verifiedPayloadSize());
}

// ── Last result persistence ──

void test_last_result_persists(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0,
                                                TEST_KEY, buf, sizeof(buf));
  v.verify(buf, len);
  TEST_ASSERT_EQUAL(VerifyResult::OK, v.lastResult());
  buf[0] = 0xFF;
  v.verify(buf, len);
  TEST_ASSERT_EQUAL(VerifyResult::BAD_MAGIC, v.lastResult());
}

// ---- Streaming header authentication (used by the OTA updater) ----

void test_verify_header_signature_ok(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0, TEST_KEY, buf,
                                   sizeof(buf));
  FirmwareHeader hdr = {};
  // Hand in only the header bytes — the payload is not needed to authenticate.
  TEST_ASSERT_EQUAL(VerifyResult::OK, v.verifyHeaderSignature(buf, FV_HEADER_SIZE, hdr));
  TEST_ASSERT_EQUAL(sizeof(SAMPLE_PAYLOAD), hdr.payloadSize);
  // The trusted digest exposed for streaming must equal the payload's real hash.
  uint8_t expect[FV_HASH_LEN];
  FirmwareVerifier::testComputeSha256(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), expect);
  TEST_ASSERT_NOT_NULL(v.verifiedDigest());
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expect, v.verifiedDigest(), FV_HASH_LEN);
}

void test_verify_header_signature_bad_sig(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[256];
  FirmwareVerifier::buildTestImage(SAMPLE_PAYLOAD, sizeof(SAMPLE_PAYLOAD), 1, 0, TEST_KEY, buf,
                                   sizeof(buf));
  buf[42] ^= 0xFF;  // corrupt signature
  FirmwareHeader hdr = {};
  TEST_ASSERT_EQUAL(VerifyResult::SIGNATURE_INVALID,
                    v.verifyHeaderSignature(buf, FV_HEADER_SIZE, hdr));
}

void test_verify_header_signature_too_short(void) {
  FirmwareVerifier v;
  v.loadPublicKey(TEST_KEY);
  uint8_t buf[FV_HEADER_SIZE] = {0};
  FirmwareHeader hdr = {};
  TEST_ASSERT_EQUAL(VerifyResult::TOO_SHORT, v.verifyHeaderSignature(buf, FV_HEADER_SIZE - 1, hdr));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_no_key_loaded);
  RUN_TEST(test_load_key);
  RUN_TEST(test_valid_image_passes);
  RUN_TEST(test_verified_payload_pointer);
  RUN_TEST(test_payload_null_before_verify);
  RUN_TEST(test_bad_magic);
  RUN_TEST(test_too_short_null);
  RUN_TEST(test_too_short_small);
  RUN_TEST(test_too_large_payload);
  RUN_TEST(test_size_mismatch);
  RUN_TEST(test_hash_mismatch);
  RUN_TEST(test_wrong_key_rejects);
  RUN_TEST(test_corrupted_signature);
  RUN_TEST(test_tampered_header_fails_signature);
  RUN_TEST(test_parse_header);
  RUN_TEST(test_parse_header_too_short);
  RUN_TEST(test_result_strings);
  RUN_TEST(test_sha256_empty_string);
  RUN_TEST(test_sha256_abc);
  RUN_TEST(test_sha256_448bit);
  RUN_TEST(test_different_payloads_different_signatures);
  RUN_TEST(test_same_payload_different_keys_reject);
  RUN_TEST(test_zero_key_rejects_nonzero_signed);
  RUN_TEST(test_build_image_buffer_too_small);
  RUN_TEST(test_empty_payload);
  RUN_TEST(test_last_result_persists);
  RUN_TEST(test_verify_header_signature_ok);
  RUN_TEST(test_verify_header_signature_bad_sig);
  RUN_TEST(test_verify_header_signature_too_short);
  return UNITY_END();
}
