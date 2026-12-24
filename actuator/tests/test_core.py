import json
import unittest

from fleet_actuator.config import ConfigError, parse_config
from fleet_actuator.core import Actuator, RequestError
from fleet_actuator.fake import FakeCompute
from fleet_actuator.models import classify_error, normalize_power
from fleet_actuator.store import MemoryStateStore, StateConflict

SUB = "11111111-1111-1111-1111-111111111111"


def make_config(**overrides):
    raw = {
        "tenant": "tenant-a",
        "vms": [
            {"name": "a1", "subscription_id": SUB, "resource_group": "rg", "vm_name": "vm-a1"},
            {"name": "a2", "subscription_id": SUB, "resource_group": "rg", "vm_name": "vm-a2"},
        ],
        "start_backoff_initial_seconds": 100,
        "start_backoff_max_seconds": 400,
    }
    raw.update(overrides)
    return parse_config(json.dumps(raw))


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class ActuatorTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.config = make_config()
        self.compute = FakeCompute(clock=self.clock)
        for vm in self.config.vms:
            self.compute.add(vm.resource_id)
        self.store = MemoryStateStore()
        self.actuator = Actuator(self.config, self.compute, self.store, clock=self.clock, jitter=lambda: 0.5)

    def vm(self, response, name):
        return next(v for v in response["vms"] if v["name"] == name)

    def test_desired_running_starts_only_mismatched_vms(self):
        response = self.actuator.put_desired({"epoch": 1, "generation": 1, "vms": {"a1": "running", "a2": "deallocated"}})
        self.assertEqual(self.compute.calls, [("start", self.config.vm("a1").resource_id)])
        self.assertEqual(self.vm(response, "a1")["last_action"]["status"], "pending")
        # Repeating the same desired state does nothing new.
        self.actuator.put_desired({"epoch": 1, "generation": 1, "vms": {"a1": "running", "a2": "deallocated"}})
        self.assertEqual(len(self.compute.calls), 1)
        states = self.actuator.states()
        self.assertEqual(self.vm(states, "a1")["power_state"], "running")
        self.assertEqual(self.vm(states, "a1")["last_action"]["status"], "succeeded")

    def test_omitted_vms_are_left_alone(self):
        self.compute.vms[self.config.vm("a1").resource_id.lower()].power = "running"
        self.actuator.put_desired({"epoch": 1, "generation": 1, "vms": {}})
        self.assertEqual(self.compute.calls, [])

    def test_deallocates_running_and_stopped(self):
        self.compute.vms[self.config.vm("a1").resource_id.lower()].power = "running"
        self.compute.vms[self.config.vm("a2").resource_id.lower()].power = "stopped"
        self.actuator.put_desired({"epoch": 1, "generation": 1, "vms": {"a1": "deallocated", "a2": "deallocated"}})
        self.assertEqual([c[0] for c in self.compute.calls], ["deallocate", "deallocate"])

    def test_rejects_stale_epoch_and_generation(self):
        self.actuator.put_desired({"epoch": 2, "generation": 5, "vms": {}})
        with self.assertRaises(RequestError) as ctx:
            self.actuator.put_desired({"epoch": 1, "generation": 9, "vms": {"a1": "running"}})
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.body["error"], "stale_epoch")
        with self.assertRaises(RequestError) as ctx:
            self.actuator.put_desired({"epoch": 2, "generation": 4, "vms": {}})
        self.assertEqual(ctx.exception.body["error"], "stale_generation")
        # A newer epoch may restart generations from any value.
        self.actuator.put_desired({"epoch": 3, "generation": 1, "vms": {}})
        self.assertEqual(self.compute.calls, [])

    def test_rejects_unknown_vms_and_bad_values(self):
        for body in (
            {"epoch": 1, "generation": 1, "vms": {"zz": "running"}},
            {"epoch": 1, "generation": 1, "vms": {"a1": "on"}},
            {"epoch": -1, "generation": 1, "vms": {}},
            {"epoch": True, "generation": 1, "vms": {}},
            [],
        ):
            with self.assertRaises(RequestError) as ctx:
                self.actuator.put_desired(body)
            self.assertEqual(ctx.exception.status, 400)

    def test_capacity_failure_is_classified_and_backed_off(self):
        rid = self.config.vm("a1").resource_id
        self.compute.fail_next_start[rid.lower()] = "OverconstrainedAllocationRequest"
        self.actuator.put_desired({"epoch": 1, "generation": 1, "vms": {"a1": "running"}})
        states = self.actuator.states()
        action = self.vm(states, "a1")["last_action"]
        self.assertEqual(action["status"], "failed")
        self.assertEqual(action["error_class"], "capacity")
        self.assertEqual(action["error_code"], "OverconstrainedAllocationRequest")
        self.assertEqual(self.vm(states, "a1")["backoff_until"], 1100.0)
        # Within backoff the timer does not retry...
        self.clock.now = 1050
        self.actuator.timer()
        self.assertEqual(len(self.compute.calls), 1)
        # ...after it, it does.
        self.clock.now = 1101
        self.actuator.timer()
        self.assertEqual(len(self.compute.calls), 2)

    def test_backoff_escalates_to_maximum(self):
        rid = self.config.vm("a1").resource_id.lower()
        durations = []
        for i in range(4):
            self.compute.fail_next_start[rid] = "ZonalAllocationFailed"
            if i == 0:
                self.actuator.put_desired({"epoch": 1, "generation": 1, "vms": {"a1": "running"}})
            else:
                self.actuator.timer()
            record = self.vm(self.actuator.states(), "a1")
            durations.append(record["backoff_until"] - self.clock.now)
            self.clock.now = record["backoff_until"] + 1
        self.assertEqual(durations, [100.0, 200.0, 400.0, 400.0])

    def test_timer_stops_starting_when_controller_silent(self):
        config = make_config(controller_silence_limit_seconds=600)
        actuator = Actuator(config, self.compute, self.store, clock=self.clock, jitter=lambda: 0.5)
        actuator.put_desired({"epoch": 1, "generation": 1, "vms": {"a1": "running"}})
        actuator.states()
        self.compute.evict(config.vm("a1").resource_id)
        self.clock.now += 300
        actuator.timer()
        self.assertEqual([c[0] for c in self.compute.calls], ["start", "start"])
        self.compute.evict(config.vm("a1").resource_id)
        self.clock.now += 700
        actuator.timer()
        self.assertEqual(len(self.compute.calls), 2, "silent controller must not cause starts")

    def test_timer_keeps_desired_after_eviction(self):
        self.actuator.put_desired({"epoch": 1, "generation": 1, "vms": {"a1": "running"}})
        self.actuator.states()
        self.compute.evict(self.config.vm("a1").resource_id)
        self.actuator.timer()
        self.assertEqual([c[0] for c in self.compute.calls], ["start", "start"])

    def test_listing_failure_is_reported_not_fatal(self):
        class Broken(FakeCompute):
            def list_power_states(self, subscription_id):
                from fleet_actuator.arm import ArmError
                raise ArmError(503, ["ServiceUnavailable"], "down")

        actuator = Actuator(self.config, Broken(clock=self.clock), self.store, clock=self.clock)
        response = actuator.put_desired({"epoch": 1, "generation": 1, "vms": {"a1": "running"}})
        self.assertEqual(self.vm(response, "a1")["power_state"], "unknown")
        self.assertEqual(len(response["errors"]), 1)
        self.assertIsNone(self.vm(response, "a1")["last_action"], "unknown power must not trigger a start")

    def test_concurrent_writer_is_retried(self):
        store = self.store
        original_save = store.save
        calls = {"n": 0}

        def flaky_save(doc, etag):
            calls["n"] += 1
            if calls["n"] == 1:
                raise StateConflict("simulated")
            return original_save(doc, etag)

        store.save = flaky_save
        self.actuator.put_desired({"epoch": 1, "generation": 1, "vms": {"a1": "running"}})
        stored, _ = store.load()
        self.assertEqual(stored["desired"], {"a1": "running"})


class ClassificationTest(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(classify_error(["OverconstrainedAllocationRequest"], 409, ""), "capacity")
        self.assertEqual(classify_error(["OperationNotAllowed"], 409, "exceeding approved LowPriorityCores quota"), "quota")
        self.assertEqual(classify_error([], 429, ""), "transient")
        self.assertEqual(classify_error(["AuthorizationFailed"], 403, "denied"), "other")
        self.assertEqual(classify_error([], None, "Allocation failed: SkuNotAvailable"), "capacity")

    def test_normalize_power(self):
        self.assertEqual(normalize_power([{"code": "ProvisioningState/succeeded"}, {"code": "PowerState/running"}]), "running")
        self.assertEqual(normalize_power([{"code": "ProvisioningState/failed"}]), "unknown")
        self.assertEqual(normalize_power(None), "unknown")


class ConfigTest(unittest.TestCase):
    def test_rejects_duplicates_and_bad_ids(self):
        base = {"name": "a", "subscription_id": SUB, "resource_group": "rg", "vm_name": "v"}
        with self.assertRaises(ConfigError):
            parse_config(json.dumps({"tenant": "t", "vms": [base, dict(base, name="b")]}))
        with self.assertRaises(ConfigError):
            parse_config(json.dumps({"tenant": "t", "vms": [dict(base, subscription_id="x")]}))
        with self.assertRaises(ConfigError):
            parse_config(json.dumps({"tenant": "t", "vms": []}))


if __name__ == "__main__":
    unittest.main()
