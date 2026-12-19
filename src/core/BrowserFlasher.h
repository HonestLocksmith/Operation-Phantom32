#pragma once
#include "FirmwareVerifier.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifndef PHANTOM32_NATIVE_TEST
#include <esp_ota_ops.h>
#include <mbedtls/sha256.h>
#include <Update.h>
#endif
#ifdef PHANTOM32_NATIVE_TEST
#include <vector>
#endif

// BrowserFlasher — firmware update verification and staging.
//
// All firmware images MUST pass Ed25519 signature verification via
// FirmwareVerifier before they can enter the flashing state.
// No unsigned path to flashing exists.
//
// The actual flashing uses ESP-IDF OTA APIs on real hardware;
// this module handles validation, staging, and rollback logic.

static constexpr size_t BF_VERSION_LEN = 16;
static constexpr size_t BF_HASH_LEN = 64;
static constexpr uint32_t BF_MAGIC = 0xE9;
static constexpr uint32_t BF_MAX_IMAGE_SIZE = 1536 * 1024;

enum class FlashStage : uint8_t { IDLE, VALIDATING, STAGED, FLASHING, VERIFYING, COMPLETE, FAILED };

enum class FlashError : uint8_t {
  NONE,
  INVALID_MAGIC,
  TOO_LARGE,
  VERSION_MISMATCH,
  SIGNATURE_INVALID,
  SIGNATURE_REQUIRED,
  WRITE_FAILED,
  VERIFY_FAILED,
  ROLLBACK_NEEDED,
};

struct FirmwareInfo {
  char version[BF_VERSION_LEN];
  uint32_t size;
  uint8_t magic;
  char sha256[BF_HASH_LEN + 1];
  bool valid;
};

struct FlashProgress {
  FlashStage stage;
  FlashError error;
  uint32_t bytesWritten;
  uint32_t totalBytes;
  uint8_t percentComplete;
};

class BrowserFlasher {
 public:
  void setVerifier(FirmwareVerifier *v) { verifier_ = v; }

  // Validate a signed firmware image. Requires a FirmwareVerifier with a
  // loaded public key. Rejects images that fail any verification step.
  bool validateSignedImage(const uint8_t *data, uint32_t size) {
    resetProgress();
    progress_.stage = FlashStage::VALIDATING;
    progress_.totalBytes = size;

    if (!verifier_ || !verifier_->hasKey()) {
      progress_.error = FlashError::SIGNATURE_INVALID;
      progress_.stage = FlashStage::FAILED;
      return false;
    }

    VerifyResult vr = verifier_->verify(data, size);
    if (vr != VerifyResult::OK) {
      if (vr == VerifyResult::BAD_MAGIC)
        progress_.error = FlashError::INVALID_MAGIC;
      else if (vr == VerifyResult::TOO_LARGE)
        progress_.error = FlashError::TOO_LARGE;
      else if (vr == VerifyResult::SIGNATURE_INVALID || vr == VerifyResult::HASH_MISMATCH)
        progress_.error = FlashError::SIGNATURE_INVALID;
      else
        progress_.error = FlashError::VERIFY_FAILED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }

    firmware_.magic = data[0];
    firmware_.size = verifier_->verifiedPayloadSize();
    firmware_.valid = true;
    signatureVerified_ = true;
    const uint8_t *digest = verifier_->verifiedDigest();
    if (digest)
      memcpy(verifiedDigest_, digest, 32);
    verifiedImageSize_ = size;
    progress_.totalBytes = firmware_.size;
    progress_.stage = FlashStage::STAGED;
    return true;
  }

  // Streaming variant of validateSignedImage: authenticate the header alone and
  // arm the flasher so beginFlash()/writeChunk()/finalize() can stream the
  // payload straight to flash with no whole-image RAM buffer. The commit is
  // still gated the same way — finalize() hashes everything written and refuses
  // to switch the boot partition unless it matches this signed digest — so a
  // tampered payload that slips past the header check is still rejected before
  // anything becomes bootable.
  bool stageHeader(const uint8_t *header, uint32_t headerLen) {
    resetProgress();
    progress_.stage = FlashStage::VALIDATING;

    if (!verifier_ || !verifier_->hasKey()) {
      progress_.error = FlashError::SIGNATURE_INVALID;
      progress_.stage = FlashStage::FAILED;
      return false;
    }

    FirmwareHeader hdr = {};
    VerifyResult vr = verifier_->verifyHeaderSignature(header, headerLen, hdr);
    if (vr != VerifyResult::OK) {
      if (vr == VerifyResult::BAD_MAGIC)
        progress_.error = FlashError::INVALID_MAGIC;
      else if (vr == VerifyResult::TOO_LARGE)
        progress_.error = FlashError::TOO_LARGE;
      else
        progress_.error = FlashError::SIGNATURE_INVALID;
      progress_.stage = FlashStage::FAILED;
      return false;
    }

    firmware_.magic = header[0];
    firmware_.size = hdr.payloadSize;
    firmware_.valid = true;
    signatureVerified_ = true;
    const uint8_t *digest = verifier_->verifiedDigest();
    if (digest)
      memcpy(verifiedDigest_, digest, 32);
    verifiedImageSize_ = FV_HEADER_SIZE + hdr.payloadSize;
    progress_.totalBytes = firmware_.size;
    progress_.stage = FlashStage::STAGED;
    return true;
  }

  bool beginFlash() {
    if (progress_.stage != FlashStage::STAGED) {
      progress_.error = FlashError::WRITE_FAILED;
      return false;
    }
    if (!signatureVerified_) {
      progress_.error = FlashError::SIGNATURE_REQUIRED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }
#ifndef PHANTOM32_NATIVE_TEST
    if (!Update.begin(firmware_.size)) {
      progress_.error = FlashError::WRITE_FAILED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }
#endif
    writeHashInit();
    progress_.stage = FlashStage::FLASHING;
    return true;
  }

  bool writeChunk(const uint8_t *data, uint32_t chunkSize) {
    if (progress_.stage != FlashStage::FLASHING) {
      progress_.error = FlashError::WRITE_FAILED;
      return false;
    }
    if (injectWriteFailure_) {
      progress_.error = FlashError::WRITE_FAILED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }
    if (!data || chunkSize == 0) {
      progress_.error = FlashError::WRITE_FAILED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }
    if (progress_.bytesWritten + chunkSize > progress_.totalBytes) {
      progress_.error = FlashError::WRITE_FAILED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }
#ifndef PHANTOM32_NATIVE_TEST
    if (Update.write(const_cast<uint8_t *>(data), chunkSize) != chunkSize) {
      progress_.error = FlashError::WRITE_FAILED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }
#endif
    writeHashUpdate(data, chunkSize);
    progress_.bytesWritten += chunkSize;
    if (progress_.totalBytes > 0)
      progress_.percentComplete =
          (uint8_t)((uint64_t)progress_.bytesWritten * 100 / progress_.totalBytes);
    return true;
  }

  bool finalize() {
    if (progress_.stage != FlashStage::FLASHING) {
      progress_.error = FlashError::VERIFY_FAILED;
      return false;
    }
    progress_.stage = FlashStage::VERIFYING;
    if (progress_.bytesWritten != progress_.totalBytes) {
      progress_.error = FlashError::VERIFY_FAILED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }
    uint8_t finalHash[32];
    writeHashFinalize(finalHash);
    if (memcmp(finalHash, verifiedDigest_, 32) != 0) {
#ifndef PHANTOM32_NATIVE_TEST
      Update.abort();
#endif
      progress_.error = FlashError::VERIFY_FAILED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }
#ifndef PHANTOM32_NATIVE_TEST
    if (!Update.end(true)) {
      progress_.error = FlashError::WRITE_FAILED;
      progress_.stage = FlashStage::FAILED;
      return false;
    }
#endif
    progress_.stage = FlashStage::COMPLETE;
    progress_.percentComplete = 100;
    return true;
  }

  bool requestRollback() {
    if (progress_.stage == FlashStage::IDLE)
      return false;
    progress_.error = FlashError::ROLLBACK_NEEDED;
    progress_.stage = FlashStage::IDLE;
    rollbackCount_++;
#ifndef PHANTOM32_NATIVE_TEST
    const esp_partition_t *prev = esp_ota_get_last_invalid_partition();
    if (!prev)
      prev = esp_ota_get_next_update_partition(nullptr);
    if (!prev)
      return false;
    esp_err_t err = esp_ota_set_boot_partition(prev);
    if (err != ESP_OK)
      return false;
    delay(500);
    ESP.restart();
#endif
    return true;
  }

  void abort() {
#ifndef PHANTOM32_NATIVE_TEST
    if (progress_.stage == FlashStage::FLASHING)
      Update.abort();
#endif
    resetProgress();
  }

  const FlashProgress &progress() const { return progress_; }
  const FirmwareInfo &firmware() const { return firmware_; }
  bool isSignatureVerified() const { return signatureVerified_; }
  uint32_t rollbackCount() const { return rollbackCount_; }
  uint32_t verifiedImageSize() const { return verifiedImageSize_; }
  const uint8_t *verifiedDigest() const { return signatureVerified_ ? verifiedDigest_ : nullptr; }

  void injectWriteFailure(bool f) { injectWriteFailure_ = f; }

  size_t exportJson(char *buf, size_t bufLen) const {
    if (!buf || bufLen < 16)
      return 0;
    size_t pos = 0;
    auto append = [&](const char *s) {
      while (*s && pos + 1 < bufLen)
        buf[pos++] = *s++;
    };
    char tmp[256];
    snprintf(tmp, sizeof(tmp),
             "{\"stage\":%u,\"error\":%u,\"progress\":%u,\"written\":%u,\"total\":%u,\"version\":"
             "\"%s\",\"signed\":%s}",
             (unsigned)progress_.stage, (unsigned)progress_.error, progress_.percentComplete,
             progress_.bytesWritten, progress_.totalBytes, firmware_.version,
             signatureVerified_ ? "true" : "false");
    append(tmp);
    buf[pos] = '\0';
    return pos;
  }

 private:
  void resetProgress() {
    progress_ = FlashProgress{};
    firmware_ = FirmwareInfo{};
    signatureVerified_ = false;
    memset(verifiedDigest_, 0, 32);
    verifiedImageSize_ = 0;
    progress_.stage = FlashStage::IDLE;
  }

  void writeHashInit() {
#ifndef PHANTOM32_NATIVE_TEST
    mbedtls_sha256_init(&sha256Ctx_);
    mbedtls_sha256_starts(&sha256Ctx_, 0);
#else
    writeHashBuf_.clear();
#endif
  }

  void writeHashUpdate(const uint8_t *data, uint32_t len) {
#ifndef PHANTOM32_NATIVE_TEST
    mbedtls_sha256_update(&sha256Ctx_, data, len);
#else
    writeHashBuf_.insert(writeHashBuf_.end(), data, data + len);
#endif
  }

  void writeHashFinalize(uint8_t out[32]) {
#ifndef PHANTOM32_NATIVE_TEST
    mbedtls_sha256_finish(&sha256Ctx_, out);
    mbedtls_sha256_free(&sha256Ctx_);
#else
    FirmwareVerifier::testComputeSha256(writeHashBuf_.data(), (uint32_t)writeHashBuf_.size(), out);
    writeHashBuf_.clear();
#endif
  }

  FlashProgress progress_ = {};
  FirmwareInfo firmware_ = {};
  FirmwareVerifier *verifier_ = nullptr;
  bool signatureVerified_ = false;
  bool injectWriteFailure_ = false;
  uint32_t rollbackCount_ = 0;
  uint8_t verifiedDigest_[32] = {};
  uint32_t verifiedImageSize_ = 0;
#ifndef PHANTOM32_NATIVE_TEST
  mbedtls_sha256_context sha256Ctx_ = {};
#else
  std::vector<uint8_t> writeHashBuf_;
#endif
};
