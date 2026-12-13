// test_fault_injection.cpp — Simulator-based fault injection scenarios.
//
// Tests power loss, memory exhaustion, storage failures, and subsystem
// faults deterministically using FaultInjector + SimulationEngine +
// TransactionalNvs + BrownoutGuard + RecoveryEngine.

#include <stdio.h>
#include <string.h>

#ifndef PHANTOM32_NATIVE_TEST
#define PHANTOM32_NATIVE_TEST
#endif
#include "../../src/core/BrowserFlasher.h"
#include "../../src/core/BrownoutGuard.h"
#include "../../src/core/EventBus.h"
#include "../../src/core/FaultInjector.h"
#include "../../src/core/RecoveryEngine.h"
#include "../../src/core/ResourceBudget.h"
#include "../../src/core/SimulationEngine.h"
#include "../../src/core/TransactionalNvs.h"
#include <unity.h>

void setUp(void) {}
void tearDown(void) {}

// ══════════════════════════════════════════════════════════════════════
// Scenario 1: Interrupted credential transaction
// ══════════════════════════════════════════════════════════════════════

void test_interrupted_credential_transaction(void) {
  TransactionalNvs txn;
  TEST_ASSERT_TRUE(txn.begin("auth"));
  TEST_ASSERT_TRUE(txn.stage("user", "admin"));
  TEST_ASSERT_TRUE(txn.stage("pass", "secret123"));

  // Simulate power failure before commit — transaction never committed
  TEST_ASSERT_EQUAL(TxnState::STAGING, txn.state());
  TEST_ASSERT_EQUAL(2, txn.stagedCount());

  // After simulated reboot, start fresh — uncommitted data is lost
  TransactionalNvs txn2;
  TEST_ASSERT_EQUAL(TxnState::IDLE, txn2.state());
  TEST_ASSERT_EQUAL(0, txn2.stagedCount());
}

void test_complete_credential_transaction(void) {
  TransactionalNvs txn;
  TEST_ASSERT_TRUE(txn.begin("auth"));
  TEST_ASSERT_TRUE(txn.stage("user", "admin"));
  TEST_ASSERT_TRUE(txn.stage("pass", "new_pass"));
  TEST_ASSERT_TRUE(txn.commit());
  TEST_ASSERT_EQUAL(TxnState::COMMITTED, txn.state());
  TEST_ASSERT_EQUAL(2, txn.result().keysWritten);
}

void test_rollback_on_injected_failure(void) {
  TransactionalNvs txn;
  TEST_ASSERT_TRUE(txn.begin("auth"));
  TEST_ASSERT_TRUE(txn.stage("key1", "value1", "old1"));
  TEST_ASSERT_TRUE(txn.stage("key2", "value2", "old2"));
  txn.injectFailureAt("key2");
  TEST_ASSERT_FALSE(txn.commit());
  TEST_ASSERT_EQUAL(TxnState::ROLLED_BACK, txn.state());
  TEST_ASSERT_EQUAL(1, txn.result().keysRolledBack);
}

// ══════════════════════════════════════════════════════════════════════
// Scenario 2: Power loss during configuration write
// ══════════════════════════════════════════════════════════════════════

void test_brownout_guard_critical_write_markers(void) {
  BrownoutGuard bg;
  bg.setBootReason(BootReason::BROWNOUT);
  bg.beginCriticalWrite();
  TEST_ASSERT_TRUE(bg.needsRecovery());

  bg.endCriticalWrite();
  TEST_ASSERT_FALSE(bg.needsRecovery());
}

void test_brownout_backup_and_recover(void) {
  BrownoutGuard bg;
  bg.setBootReason(BootReason::BROWNOUT);
  bg.beginCriticalWrite();
  TEST_ASSERT_TRUE(bg.backup("wifi_ssid", "MyNetwork"));
  TEST_ASSERT_TRUE(bg.backup("wifi_pass", "password123"));
  TEST_ASSERT_EQUAL(2, bg.backupCount());

  size_t recovered = bg.recover();
  TEST_ASSERT_EQUAL(2, recovered);
}

void test_brownout_recovery_after_power_loss(void) {
  BrownoutGuard bg;
  bg.setBootReason(BootReason::BROWNOUT);
  bg.beginCriticalWrite();
  bg.backup("config_key", "safe_value");

  TEST_ASSERT_TRUE(bg.needsRecovery());

  size_t restored = bg.recover();
  TEST_ASSERT_EQUAL(1, restored);
  TEST_ASSERT_FALSE(bg.needsRecovery());
}

// ══════════════════════════════════════════════════════════════════════
// Scenario 3: Memory exhaustion detection and recovery
// ══════════════════════════════════════════════════════════════════════

void test_resource_budget_violation(void) {
  ResourceBudget<4> rb;
  ResourceLimits lim = {};
  lim.heapLimit = 1024;
  lim.stackLimit = 512;
  TEST_ASSERT_TRUE(rb.registerModule("wifi", lim));

  ResourceUsage usage = {};
  usage.heapUsed = 2048;
  rb.recordUsage("wifi", usage);
  TEST_ASSERT_TRUE(rb.isOverBudget("wifi"));
  TEST_ASSERT_EQUAL(1, rb.violationCount("wifi"));
}

void test_resource_budget_safe_degradation(void) {
  ResourceBudget<4> rb;
  ResourceLimits lim = {};
  lim.heapLimit = 4096;
  TEST_ASSERT_TRUE(rb.registerModule("ble", lim));

  // Normal usage
  ResourceUsage u1 = {};
  u1.heapUsed = 2000;
  rb.recordUsage("ble", u1);
  TEST_ASSERT_FALSE(rb.isOverBudget("ble"));

  // Memory pressure event
  ResourceUsage u2 = {};
  u2.heapUsed = 5000;
  rb.recordUsage("ble", u2);
  TEST_ASSERT_TRUE(rb.isOverBudget("ble"));

  BudgetSummary s = rb.summary();
  TEST_ASSERT_EQUAL(1, s.hardViolations);
}

void test_resource_budget_multiple_modules(void) {
  ResourceBudget<4> rb;
  ResourceLimits l1 = {};
  l1.heapLimit = 1000;
  ResourceLimits l2 = {};
  l2.heapLimit = 2000;
  rb.registerModule("web", l1);
  rb.registerModule("ble", l2);

  ResourceUsage u = {};
  u.heapUsed = 1500;
  rb.recordUsage("web", u);
  rb.recordUsage("ble", u);

  TEST_ASSERT_TRUE(rb.isOverBudget("web"));
  TEST_ASSERT_FALSE(rb.isOverBudget("ble"));
}

// ══════════════════════════════════════════════════════════════════════
// Scenario 4: Subsystem failure tracking and recovery
// ══════════════════════════════════════════════════════════════════════

void test_recovery_engine_failure_tracking(void) {
  RecoveryEngine re;
  TEST_ASSERT_EQUAL(RecoveryState::NORMAL, re.currentState());

  re.recordFailure("wifi", "WiFi init failed", FailureSeverity::SEV_HIGH, true, 1000);
  TEST_ASSERT_EQUAL(RecoveryState::SAFE_MODE, re.currentState());
  TEST_ASSERT_EQUAL(1, re.activeFailureCount());
}

static bool mockRecoveryHandler(const char *name, void *ctx) {
  int *counter = (int *)ctx;
  if (counter)
    ++(*counter);
  return true;
}

void test_recovery_handler_invocation(void) {
  RecoveryEngine re;
  int callCount = 0;
  re.registerHandler("wifi", mockRecoveryHandler, &callCount);
  re.recordFailure("wifi", "WiFi down", FailureSeverity::SEV_MEDIUM, true, 1000);
  TEST_ASSERT_EQUAL(RecoveryState::DEGRADED, re.currentState());

  TEST_ASSERT_TRUE(re.attemptRecovery("wifi", 2000));
  TEST_ASSERT_EQUAL(1, callCount);
  TEST_ASSERT_EQUAL(RecoveryState::NORMAL, re.currentState());
}

static bool failingRecoveryHandler(const char *, void *) {
  return false;
}

void test_recovery_handler_failure(void) {
  RecoveryEngine re;
  re.registerHandler("ble", failingRecoveryHandler, nullptr);
  re.recordFailure("ble", "BLE crash", FailureSeverity::SEV_MEDIUM, true, 1000);

  TEST_ASSERT_FALSE(re.attemptRecovery("ble", 2000));
  TEST_ASSERT_EQUAL(1, re.activeFailureCount());
  TEST_ASSERT_EQUAL(RecoveryState::DEGRADED, re.currentState());
}

void test_critical_failure_escalation(void) {
  RecoveryEngine re;
  re.recordFailure("nvs", "NVS corrupt", FailureSeverity::SEV_CRITICAL, false, 1000);
  TEST_ASSERT_EQUAL(RecoveryState::FAILED, re.currentState());
  TEST_ASSERT_FALSE(re.hasRecoverable());
}

void test_multiple_failures_state_transitions(void) {
  RecoveryEngine re;
  re.recordFailure("wifi", "WiFi init", FailureSeverity::SEV_LOW, true, 100);
  TEST_ASSERT_EQUAL(RecoveryState::DEGRADED, re.currentState());

  re.recordFailure("ble", "BLE crash", FailureSeverity::SEV_HIGH, true, 200);
  TEST_ASSERT_EQUAL(RecoveryState::SAFE_MODE, re.currentState());

  re.attemptRecovery("ble", 300);
  TEST_ASSERT_EQUAL(RecoveryState::DEGRADED, re.currentState());

  re.attemptRecovery("wifi", 400);
  TEST_ASSERT_EQUAL(RecoveryState::NORMAL, re.currentState());
}

// ══════════════════════════════════════════════════════════════════════
// Scenario 5: Simulation engine + fault injector integration
// ══════════════════════════════════════════════════════════════════════

void test_simulated_power_loss_scenario(void) {
  SimulationEngine sim;

  sim.createScenario("power_loss_during_write", "NVS write interrupted by power loss", 5000);
  sim.addScenarioEvent("power_loss_during_write", SimEventType::CONFIG_CHANGE, "nvs", "begin_write",
                       1000);
  sim.addScenarioEvent("power_loss_during_write", SimEventType::POWER_LOSS, "system",
                       "brownout_detected", 1500);
  sim.addScenarioEvent("power_loss_during_write", SimEventType::HARDWARE_RECOVERY, "system",
                       "reboot_complete", 3000);
  TEST_ASSERT_TRUE(sim.validateScenario("power_loss_during_write"));

  size_t replayed = sim.replayScenario("power_loss_during_write", 0);
  TEST_ASSERT_EQUAL(3, replayed);
  TEST_ASSERT_EQUAL(1, sim.countEventsOfType(SimEventType::POWER_LOSS));
  TEST_ASSERT_EQUAL(1, sim.countEventsOfType(SimEventType::HARDWARE_RECOVERY));
}

void test_memory_pressure_scenario(void) {
  FaultInjector fi;

  fi.addFault(FaultType::MEMORY_PRESSURE, "heap", "Low memory condition", 100, 500);
  TEST_ASSERT_FALSE(fi.hasFault("heap"));

  fi.tick(50);
  TEST_ASSERT_FALSE(fi.hasFault("heap"));

  fi.tick(100);
  TEST_ASSERT_TRUE(fi.hasFault("heap"));
  TEST_ASSERT_TRUE(fi.hasFaultOfType("heap", FaultType::MEMORY_PRESSURE));

  fi.tick(500);
  TEST_ASSERT_FALSE(fi.hasFault("heap"));
  TEST_ASSERT_EQUAL(2, fi.eventCount());
}

void test_cascading_fault_scenario(void) {
  FaultInjector fi;
  RecoveryEngine re;

  fi.addFault(FaultType::FAILED_INIT, "wifi", "WiFi hardware init failed", 100);
  fi.addFault(FaultType::RESOURCE_EXHAUSTION, "heap", "Memory exhausted", 200);
  fi.addFault(FaultType::CORRUPTED_CONFIG, "nvs", "NVS checksum mismatch", 300);

  fi.tick(100);
  TEST_ASSERT_TRUE(fi.hasFault("wifi"));
  re.recordFailure("wifi", "WiFi hardware init failed", FailureSeverity::SEV_HIGH, true, 100);

  fi.tick(200);
  TEST_ASSERT_TRUE(fi.hasFault("heap"));
  re.recordFailure("heap", "Memory exhausted", FailureSeverity::SEV_CRITICAL, false, 200);
  TEST_ASSERT_EQUAL(RecoveryState::FAILED, re.currentState());

  fi.tick(300);
  TEST_ASSERT_TRUE(fi.hasFault("nvs"));
  re.recordFailure("nvs", "NVS checksum mismatch", FailureSeverity::SEV_HIGH, false, 300);
  TEST_ASSERT_EQUAL(3, fi.activeFaultCount());
  TEST_ASSERT_EQUAL(3, re.activeFailureCount());
}

void test_watchdog_reset_scenario(void) {
  FaultInjector fi;
  SimulationEngine sim;

  fi.addFault(FaultType::WATCHDOG_RESET, "system", "Task watchdog expired", 1000, 2000);
  sim.recordEvent(SimEventType::MODULE_START, "webserver", "started", 0);

  fi.tick(500);
  TEST_ASSERT_FALSE(fi.hasFault("system"));

  fi.tick(1000);
  TEST_ASSERT_TRUE(fi.hasFaultOfType("system", FaultType::WATCHDOG_RESET));
  sim.recordEvent(SimEventType::HARDWARE_FAULT, "system", "watchdog_triggered", 1000);

  fi.tick(2000);
  TEST_ASSERT_FALSE(fi.hasFault("system"));
  sim.recordEvent(SimEventType::HARDWARE_RECOVERY, "system", "watchdog_recovered", 2000);

  TEST_ASSERT_EQUAL(1, sim.countEventsOfType(SimEventType::HARDWARE_FAULT));
  TEST_ASSERT_EQUAL(1, sim.countEventsOfType(SimEventType::HARDWARE_RECOVERY));
}

// ══════════════════════════════════════════════════════════════════════
// Scenario 6: EventBus under fault conditions
// ══════════════════════════════════════════════════════════════════════

void test_eventbus_during_faults(void) {
  EventBus eb;
  FaultInjector fi;

  fi.addFault(FaultType::RESOURCE_EXHAUSTION, "eventbus", "Ring buffer full", 100);

  eb.emit("wifi", EventSeverity::ERROR, "CONN_LOST", "WiFi connection dropped", 50);
  TEST_ASSERT_EQUAL(1, eb.eventCount());

  fi.tick(100);
  TEST_ASSERT_TRUE(fi.hasFault("eventbus"));

  eb.emit("ble", EventSeverity::WARNING, "SCAN_FAIL", "BLE scan timeout", 150);
  TEST_ASSERT_EQUAL(2, eb.eventCount());
}

void test_eventbus_ring_buffer_wraparound(void) {
  EventBus eb;
  for (size_t i = 0; i < EB_RING_SIZE + 5; ++i) {
    char code[16];
    snprintf(code, sizeof(code), "EVT_%zu", i);
    eb.emit("test", EventSeverity::INFO, code, "test event", i * 100);
  }
  TEST_ASSERT_EQUAL(EB_RING_SIZE, eb.eventCount());
}

// ══════════════════════════════════════════════════════════════════════
// Scenario 7: Firmware update interrupted
// ══════════════════════════════════════════════════════════════════════

static const uint8_t FI_TEST_KEY[FV_KEY_LEN] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20};
static const uint8_t FI_PAYLOAD[] = {0xE9, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06};

static const uint8_t *payloadPtr(const uint8_t *image) {
  return image + FV_HEADER_SIZE;
}

void test_firmware_update_write_failure(void) {
  FirmwareVerifier fv;
  fv.loadPublicKey(FI_TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(FI_PAYLOAD, sizeof(FI_PAYLOAD), 1, 0, FI_TEST_KEY,
                                                buf, sizeof(buf));
  TEST_ASSERT_TRUE(bf.validateSignedImage(buf, (uint32_t)len));

  bf.injectWriteFailure(true);
  TEST_ASSERT_TRUE(bf.beginFlash());
  TEST_ASSERT_FALSE(bf.writeChunk(payloadPtr(buf), sizeof(FI_PAYLOAD)));
  TEST_ASSERT_EQUAL(FlashError::WRITE_FAILED, bf.progress().error);

  TEST_ASSERT_TRUE(bf.requestRollback());
  TEST_ASSERT_EQUAL(1, bf.rollbackCount());
}

void test_firmware_update_incomplete_write(void) {
  FirmwareVerifier fv;
  fv.loadPublicKey(FI_TEST_KEY);
  BrowserFlasher bf;
  bf.setVerifier(&fv);
  uint8_t buf[256];
  size_t len = FirmwareVerifier::buildTestImage(FI_PAYLOAD, sizeof(FI_PAYLOAD), 2, 0, FI_TEST_KEY,
                                                buf, sizeof(buf));
  TEST_ASSERT_TRUE(bf.validateSignedImage(buf, (uint32_t)len));
  TEST_ASSERT_TRUE(bf.beginFlash());
  bf.writeChunk(payloadPtr(buf), 4);
  TEST_ASSERT_FALSE(bf.finalize());
  TEST_ASSERT_EQUAL(FlashError::VERIFY_FAILED, bf.progress().error);
}

// ══════════════════════════════════════════════════════════════════════
// Scenario 8: Diagnostic snapshot under fault
// ══════════════════════════════════════════════════════════════════════

void test_recovery_snapshot_during_fault(void) {
  RecoveryEngine re;
  re.recordFailure("wifi", "Init failed", FailureSeverity::SEV_HIGH, true, 1000);
  TEST_ASSERT_TRUE(re.saveSnapshot("pre_recovery", 1000));

  re.attemptRecovery("wifi", 2000);
  TEST_ASSERT_TRUE(re.saveSnapshot("post_recovery", 2000));

  const DiagnosticSnapshot *pre = re.snapshotFor("pre_recovery");
  const DiagnosticSnapshot *post = re.snapshotFor("post_recovery");
  TEST_ASSERT_NOT_NULL(pre);
  TEST_ASSERT_NOT_NULL(post);
  TEST_ASSERT_EQUAL(1, pre->activeFailures);
  TEST_ASSERT_EQUAL(0, post->activeFailures);
  TEST_ASSERT_EQUAL(RecoveryState::SAFE_MODE, pre->state);
  TEST_ASSERT_EQUAL(RecoveryState::NORMAL, post->state);
}

int main(void) {
  UNITY_BEGIN();

  // Scenario 1: Interrupted credential transaction
  RUN_TEST(test_interrupted_credential_transaction);
  RUN_TEST(test_complete_credential_transaction);
  RUN_TEST(test_rollback_on_injected_failure);

  // Scenario 2: Power loss during configuration write
  RUN_TEST(test_brownout_guard_critical_write_markers);
  RUN_TEST(test_brownout_backup_and_recover);
  RUN_TEST(test_brownout_recovery_after_power_loss);

  // Scenario 3: Memory exhaustion detection and recovery
  RUN_TEST(test_resource_budget_violation);
  RUN_TEST(test_resource_budget_safe_degradation);
  RUN_TEST(test_resource_budget_multiple_modules);

  // Scenario 4: Subsystem failure tracking and recovery
  RUN_TEST(test_recovery_engine_failure_tracking);
  RUN_TEST(test_recovery_handler_invocation);
  RUN_TEST(test_recovery_handler_failure);
  RUN_TEST(test_critical_failure_escalation);
  RUN_TEST(test_multiple_failures_state_transitions);

  // Scenario 5: Simulation engine + fault injector integration
  RUN_TEST(test_simulated_power_loss_scenario);
  RUN_TEST(test_memory_pressure_scenario);
  RUN_TEST(test_cascading_fault_scenario);
  RUN_TEST(test_watchdog_reset_scenario);

  // Scenario 6: EventBus under fault conditions
  RUN_TEST(test_eventbus_during_faults);
  RUN_TEST(test_eventbus_ring_buffer_wraparound);

  // Scenario 7: Firmware update interrupted
  RUN_TEST(test_firmware_update_write_failure);
  RUN_TEST(test_firmware_update_incomplete_write);

  // Scenario 8: Diagnostic snapshot under fault
  RUN_TEST(test_recovery_snapshot_during_fault);

  return UNITY_END();
}
