// test_browser_flasher.cpp — Tests for BrowserFlasher.
//
// All firmware paths go through validateSignedImage() which requires
// a FirmwareVerifier with a loaded public key and a properly signed image.
// writeChunk() accepts actual payload bytes and finalize() verifies
// their hash matches the authenticated digest.

#include <stdio.h>
#include <string.h>

#ifndef PHANTOM32_NATIVE_TEST
#define PHANTOM32_NATIVE_TEST
#endif
#include "../../src/core/BrowserFlasher.h"
#include "unity.h"

void setUp() {}
void tearDown() {}

static const uint8_t TEST_KEY[FV_KEY_LEN] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20};

static const uint8_t WRONG_KEY[FV_KEY_LEN] = {
    0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0,
    0xef, 0xee, 0xed, 0xec, 0xeb, 0xea, 0xe9, 0xe8, 0xe7, 0xe6, 0xe5, 0xe4, 0xe3, 0xe2, 0xe1, 0xe0};

static const uint8_t PAYLOAD[] = {0xE9, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};

static const uint8_t *payloadPtr(const uint8_t *image) {
  return image + FV_HEADER_SIZE;
}

static void test_validate_signed_image() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_TRUE(bf.validateSignedImage(buf, (uint32_t)len));
  TEST_ASSERT_EQUAL(FlashStage::STAGED, bf.progress().stage);
  TEST_ASSERT_TRUE(bf.isSignatureVerified());
}

static void test_validate_no_verifier() {
  BrowserFlasher bf;
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_FALSE(bf.validateSignedImage(buf, (uint32_t)len));
  TEST_ASSERT_EQUAL(FlashStage::FAILED, bf.progress().stage);
  TEST_ASSERT_EQUAL(FlashError::SIGNATURE_INVALID, bf.progress().error);
}

static void test_validate_no_key() {
  FirmwareVerifier fv;
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_FALSE(bf.validateSignedImage(buf, (uint32_t)len));
  TEST_ASSERT_EQUAL(FlashError::SIGNATURE_INVALID, bf.progress().error);
}

static void test_validate_wrong_key() {
  FirmwareVerifier fv;
  fv.loadPublicKey(WRONG_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_FALSE(bf.validateSignedImage(buf, (uint32_t)len));
  TEST_ASSERT_EQUAL(FlashError::SIGNATURE_INVALID, bf.progress().error);
}

static void test_validate_bad_magic() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  buf[0] = 0xFF;
  TEST_ASSERT_FALSE(bf.validateSignedImage(buf, (uint32_t)len));
  TEST_ASSERT_EQUAL(FlashError::INVALID_MAGIC, bf.progress().error);
}

static void test_begin_flash_requires_signature() {
  BrowserFlasher bf;
  TEST_ASSERT_FALSE(bf.beginFlash());
  TEST_ASSERT_EQUAL(FlashError::WRITE_FAILED, bf.progress().error);
}

static void test_begin_flash_after_signed_validation() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  TEST_ASSERT_TRUE(bf.beginFlash());
  TEST_ASSERT_EQUAL(FlashStage::FLASHING, bf.progress().stage);
}

static void test_write_chunk() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  bf.beginFlash();
  TEST_ASSERT_TRUE(bf.writeChunk(payloadPtr(buf), 4));
  TEST_ASSERT_EQUAL(4, (int)bf.progress().bytesWritten);
}

static void test_write_chunk_failure() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  bf.beginFlash();
  bf.injectWriteFailure(true);
  TEST_ASSERT_FALSE(bf.writeChunk(payloadPtr(buf), 4));
  TEST_ASSERT_EQUAL(FlashStage::FAILED, bf.progress().stage);
  TEST_ASSERT_EQUAL(FlashError::WRITE_FAILED, bf.progress().error);
}

static void test_write_chunk_null_data() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  bf.beginFlash();
  TEST_ASSERT_FALSE(bf.writeChunk(nullptr, 4));
  TEST_ASSERT_EQUAL(FlashError::WRITE_FAILED, bf.progress().error);
}

static void test_write_chunk_overflow() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  bf.beginFlash();
  TEST_ASSERT_FALSE(bf.writeChunk(payloadPtr(buf), sizeof(PAYLOAD) + 1));
  TEST_ASSERT_EQUAL(FlashError::WRITE_FAILED, bf.progress().error);
}

static void test_finalize_success() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  bf.beginFlash();
  bf.writeChunk(payloadPtr(buf), sizeof(PAYLOAD));
  TEST_ASSERT_TRUE(bf.finalize());
  TEST_ASSERT_EQUAL(FlashStage::COMPLETE, bf.progress().stage);
  TEST_ASSERT_EQUAL(100, bf.progress().percentComplete);
}

static void test_finalize_incomplete() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  bf.beginFlash();
  bf.writeChunk(payloadPtr(buf), 2);
  TEST_ASSERT_FALSE(bf.finalize());
  TEST_ASSERT_EQUAL(FlashError::VERIFY_FAILED, bf.progress().error);
}

static void test_finalize_tampered_data() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  bf.beginFlash();
  uint8_t tampered[sizeof(PAYLOAD)];
  memcpy(tampered, PAYLOAD, sizeof(PAYLOAD));
  tampered[0] ^= 0xFF;
  bf.writeChunk(tampered, sizeof(PAYLOAD));
  TEST_ASSERT_FALSE(bf.finalize());
  TEST_ASSERT_EQUAL(FlashError::VERIFY_FAILED, bf.progress().error);
}

static void test_rollback() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  bf.beginFlash();
  TEST_ASSERT_TRUE(bf.requestRollback());
  TEST_ASSERT_EQUAL(FlashStage::IDLE, bf.progress().stage);
  TEST_ASSERT_EQUAL(1, (int)bf.rollbackCount());
}

static void test_rollback_idle() {
  BrowserFlasher bf;
  TEST_ASSERT_FALSE(bf.requestRollback());
}

static void test_abort() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  bf.beginFlash();
  bf.abort();
  TEST_ASSERT_EQUAL(FlashStage::IDLE, bf.progress().stage);
}

static void test_firmware_info() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 2, 1, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  TEST_ASSERT_EQUAL(sizeof(PAYLOAD), bf.firmware().size);
  TEST_ASSERT_TRUE(bf.firmware().valid);
}

static void test_export_json() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  char json[512];
  size_t jlen = bf.exportJson(json, sizeof(json));
  TEST_ASSERT_TRUE(jlen > 0);
  TEST_ASSERT_NOT_NULL(strstr(json, "\"signed\":true"));
}

static void test_verified_digest_bound() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len =
      FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  bf.validateSignedImage(buf, (uint32_t)len);
  TEST_ASSERT_NOT_NULL(bf.verifiedDigest());
  TEST_ASSERT_EQUAL(len, bf.verifiedImageSize());
}

static void test_no_unsigned_path_to_flash() {
  BrowserFlasher bf;
  TEST_ASSERT_FALSE(bf.beginFlash());
  TEST_ASSERT_FALSE(bf.isSignatureVerified());
}

// ---- Streaming OTA path: stageHeader() authenticates the header alone, then
// the payload is streamed through the same writeChunk()/finalize() machinery
// without ever buffering the whole image. These prove the OTA updater's new
// constant-memory path behaves identically to the whole-image path. ----

static void test_stage_header_valid() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  // Only the header is handed in — the payload is not present yet.
  TEST_ASSERT_TRUE(bf.stageHeader(buf, (uint32_t)FV_HEADER_SIZE));
  TEST_ASSERT_EQUAL(FlashStage::STAGED, bf.progress().stage);
  TEST_ASSERT_TRUE(bf.isSignatureVerified());
  TEST_ASSERT_EQUAL(sizeof(PAYLOAD), bf.firmware().size);
}

static void test_stage_header_bad_magic() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  buf[0] = 0xFF;
  TEST_ASSERT_FALSE(bf.stageHeader(buf, (uint32_t)FV_HEADER_SIZE));
  TEST_ASSERT_EQUAL(FlashError::INVALID_MAGIC, bf.progress().error);
}

static void test_stage_header_bad_signature() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  buf[42] ^= 0xFF;  // flip a signature byte
  TEST_ASSERT_FALSE(bf.stageHeader(buf, (uint32_t)FV_HEADER_SIZE));
  TEST_ASSERT_EQUAL(FlashError::SIGNATURE_INVALID, bf.progress().error);
}

static void test_stage_header_no_key() {
  FirmwareVerifier fv;  // no key loaded
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_FALSE(bf.stageHeader(buf, (uint32_t)FV_HEADER_SIZE));
  TEST_ASSERT_EQUAL(FlashStage::FAILED, bf.progress().stage);
}

static void test_streaming_flash_roundtrip() {
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_TRUE(bf.stageHeader(buf, (uint32_t)FV_HEADER_SIZE));
  TEST_ASSERT_TRUE(bf.beginFlash());
  // stream the payload in two chunks, as the OTA task does
  TEST_ASSERT_TRUE(bf.writeChunk(payloadPtr(buf), 4));
  TEST_ASSERT_TRUE(bf.writeChunk(payloadPtr(buf) + 4, sizeof(PAYLOAD) - 4));
  TEST_ASSERT_TRUE(bf.finalize());
  TEST_ASSERT_EQUAL(FlashStage::COMPLETE, bf.progress().stage);
}

static void test_streaming_tampered_payload_rejected() {
  // The header is authentic (passes stageHeader) but the streamed payload is
  // altered in transit. finalize() must still refuse to commit — this is the
  // security guarantee that makes streaming-before-full-verify safe.
  FirmwareVerifier fv;
  fv.loadPublicKey(TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  FirmwareVerifier::buildTestImage(PAYLOAD, sizeof(PAYLOAD), 1, 0, TEST_KEY, buf, sizeof(buf));
  TEST_ASSERT_TRUE(bf.stageHeader(buf, (uint32_t)FV_HEADER_SIZE));
  TEST_ASSERT_TRUE(bf.beginFlash());
  uint8_t tampered[sizeof(PAYLOAD)];
  memcpy(tampered, PAYLOAD, sizeof(PAYLOAD));
  tampered[3] ^= 0x01;  // one bit different
  bf.writeChunk(tampered, sizeof(PAYLOAD));
  TEST_ASSERT_FALSE(bf.finalize());
  TEST_ASSERT_EQUAL(FlashError::VERIFY_FAILED, bf.progress().error);
}

static void test_embedded_key_loads() {
  FirmwareVerifier fv;
  TEST_ASSERT_TRUE(fv.loadEmbeddedKey());
  TEST_ASSERT_TRUE(fv.hasKey());
}

int main() {
  UNITY_BEGIN();
  RUN_TEST(test_validate_signed_image);
  RUN_TEST(test_validate_no_verifier);
  RUN_TEST(test_validate_no_key);
  RUN_TEST(test_validate_wrong_key);
  RUN_TEST(test_validate_bad_magic);
  RUN_TEST(test_begin_flash_requires_signature);
  RUN_TEST(test_begin_flash_after_signed_validation);
  RUN_TEST(test_write_chunk);
  RUN_TEST(test_write_chunk_failure);
  RUN_TEST(test_write_chunk_null_data);
  RUN_TEST(test_write_chunk_overflow);
  RUN_TEST(test_finalize_success);
  RUN_TEST(test_finalize_incomplete);
  RUN_TEST(test_finalize_tampered_data);
  RUN_TEST(test_rollback);
  RUN_TEST(test_rollback_idle);
  RUN_TEST(test_abort);
  RUN_TEST(test_firmware_info);
  RUN_TEST(test_export_json);
  RUN_TEST(test_verified_digest_bound);
  RUN_TEST(test_no_unsigned_path_to_flash);
  RUN_TEST(test_stage_header_valid);
  RUN_TEST(test_stage_header_bad_magic);
  RUN_TEST(test_stage_header_bad_signature);
  RUN_TEST(test_stage_header_no_key);
  RUN_TEST(test_streaming_flash_roundtrip);
  RUN_TEST(test_streaming_tampered_payload_rejected);
  RUN_TEST(test_embedded_key_loads);
  return UNITY_END();
}
