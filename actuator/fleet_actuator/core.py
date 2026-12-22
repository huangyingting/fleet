"""Actuator core: observe VM power, accept desired state, reconcile.

Rules (see docs/architecture.md):
* Power is observed with one batched ``statusOnly`` list per subscription.
* Desired state is persisted before any action; requests carrying an older
  controller epoch or generation are rejected.
* Start/deallocate are begun but never awaited; outcomes are resolved from
  the async-operation URL on later invocations.
* Only VMs whose desired and observed state differ are touched. VMs absent
  from the desired map are left alone.
* RunCommand is never used.
"""
from __future__ import annotations

import logging
import random
import time
from typing import Callable

from .arm import ArmError, Compute
from .config import Config, VmConfig
from .models import DESIRED_VALUES, classify_error
from .store import StateConflict, StateStore

log = logging.getLogger("fleet.actuator")

SCHEMA = 1
_SAVE_ATTEMPTS = 4


class RequestError(Exception):
    def __init__(self, status: int, error: str, message: str, **extra):
        super().__init__(message)
        self.status = status
        self.body = {"error": error, "message": message, **extra}


def _empty_document() -> dict:
    return {
        "schema": SCHEMA,
        "epoch": 0,
        "generation": 0,
        "desired": {},
        "last_controller_contact": 0.0,
        "vms": {},
    }


class Actuator:
    def __init__(
        self,
        config: Config,
        compute: Compute,
        store: StateStore,
        clock: Callable[[], float] = time.time,
        jitter: Callable[[], float] = random.random,
    ):
        self.config = config
        self.compute = compute
        self.store = store
        self.clock = clock
        self.jitter = jitter

    # ------------------------------------------------------------ public API
    def states(self) -> dict:
        """Controller poll: resolve pending operations and report power."""

        def apply(doc: dict, now: float) -> dict:
            doc["last_controller_contact"] = now
            self._resolve_pending(doc, now)
            powers, errors = self._observe()
            return self._response(doc, powers, errors, now)

        return self._transaction(apply)

    def put_desired(self, body: object) -> dict:
        epoch, generation, desired = self._validate_desired(body)

        def apply(doc: dict, now: float) -> dict:
            current = (doc["epoch"], doc["generation"])
            if epoch < doc["epoch"]:
                raise RequestError(409, "stale_epoch", "a newer controller epoch has been seen",
                                   epoch=doc["epoch"], generation=doc["generation"])
            if epoch == doc["epoch"] and generation < doc["generation"]:
                raise RequestError(409, "stale_generation", "a newer desired state has been seen",
                                   epoch=doc["epoch"], generation=doc["generation"])
            if (epoch, generation) != current:
                log.info("desired state epoch=%s generation=%s: %s", epoch, generation, desired)
            doc["epoch"], doc["generation"] = epoch, generation
            doc["desired"] = desired
            doc["last_controller_contact"] = now
            self._resolve_pending(doc, now)
            powers, errors = self._observe()
            self._reconcile(doc, powers, now, from_timer=False)
            return self._response(doc, powers, errors, now)

        return self._transaction(apply)

    def timer(self) -> dict:
        """Safety net: keep enforcing the last desired state."""

        def apply(doc: dict, now: float) -> dict:
            self._resolve_pending(doc, now)
            powers, errors = self._observe()
            self._reconcile(doc, powers, now, from_timer=True)
            return self._response(doc, powers, errors, now)

        return self._transaction(apply)

    # ------------------------------------------------------------ internals
    def _transaction(self, apply: Callable[[dict, float], dict]) -> dict:
        """Load, mutate, save with ETag; retry on concurrent writers.

        A retry may repeat an ARM start/deallocate, which is idempotent.
        """
        for attempt in range(_SAVE_ATTEMPTS):
            doc, etag = self.store.load()
            if not doc:
                doc = _empty_document()
            if doc.get("schema") != SCHEMA:
                raise RuntimeError(f"unsupported actuator state schema {doc.get('schema')}")
            result = apply(doc, self.clock())
            try:
                self.store.save(doc, etag)
                return result
            except StateConflict:
                if attempt == _SAVE_ATTEMPTS - 1:
                    raise
                log.info("state changed concurrently; retrying")
                time.sleep(0.2 + self.jitter() * 0.5)
        raise AssertionError("unreachable")

    def _validate_desired(self, body: object) -> tuple[int, int, dict[str, str]]:
        if not isinstance(body, dict):
            raise RequestError(400, "invalid_request", "body must be a JSON object")
        epoch, generation, vms = body.get("epoch"), body.get("generation"), body.get("vms")
        for name, value in (("epoch", epoch), ("generation", generation)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise RequestError(400, "invalid_request", f"{name} must be a non-negative integer")
        if not isinstance(vms, dict):
            raise RequestError(400, "invalid_request", "vms must be an object")
        for name, value in vms.items():
            if self.config.vm(name) is None:
                raise RequestError(400, "unknown_vm", f"vm {name!r} is not in this actuator's inventory")
            if value not in DESIRED_VALUES:
                raise RequestError(400, "invalid_request", f"vm {name!r}: invalid desired value")
        return epoch, generation, dict(vms)

    def _record(self, doc: dict, name: str) -> dict:
        record = doc["vms"].setdefault(name, {})
        record.setdefault("last_action", None)
        record.setdefault("operation_url", None)
        record.setdefault("backoff_until", 0.0)
        record.setdefault("failures", 0)
        return record

    def _observe(self) -> tuple[dict[str, tuple[str, str | None]], list[str]]:
        by_subscription: dict[str, list[VmConfig]] = {}
        for vm in self.config.vms:
            by_subscription.setdefault(vm.subscription_id, []).append(vm)
        powers: dict[str, tuple[str, str | None]] = {}
        errors: list[str] = []
        for subscription, vms in by_subscription.items():
            try:
                listed = self.compute.list_power_states(subscription)
            except ArmError as exc:
                errors.append(f"subscription {subscription}: {exc}")
                log.warning("power state listing failed for %s: %s", subscription, exc)
                continue
            for vm in vms:
                powers[vm.name] = listed.get(vm.resource_id.lower(), ("unknown", None))
        return powers, errors

    def _backoff_seconds(self, failures: int) -> float:
        base = min(
            self.config.start_backoff_initial_seconds * (2 ** max(failures - 1, 0)),
            self.config.start_backoff_max_seconds,
        )
        return base * (0.8 + 0.4 * self.jitter())

    def _fail(self, record: dict, kind: str, now: float, codes: list[str], status: int | None, message: str) -> None:
        error_class = classify_error(codes, status, message)
        record["last_action"] = {
            "kind": kind,
            "at": record["last_action"]["at"] if record.get("last_action") else now,
            "status": "failed",
            "error_code": codes[-1] if codes else (f"HTTP{status}" if status else None),
            "error_class": error_class,
            "error_message": message[:300],
        }
        record["operation_url"] = None
        if kind == "start":
            record["failures"] += 1
            record["backoff_until"] = now + self._backoff_seconds(record["failures"])

    def _resolve_pending(self, doc: dict, now: float) -> None:
        for vm in self.config.vms:
            record = self._record(doc, vm.name)
            action = record["last_action"]
            if not action or action["status"] != "pending":
                continue
            url = record.get("operation_url")
            if url:
                try:
                    status, codes, message = self.compute.operation_status(url)
                except ArmError as exc:
                    log.warning("operation status for %s unavailable: %s", vm.name, exc)
                    status, codes, message = "InProgress", [], ""
            else:
                status, codes, message = "Succeeded", [], ""
            if status == "Succeeded":
                action["status"] = "succeeded"
                record["operation_url"] = None
                if action["kind"] == "start":
                    record["failures"] = 0
                    record["backoff_until"] = 0.0
            elif status in {"Failed", "Canceled"}:
                self._fail(record, action["kind"], now, codes, None, message or status)
                log.warning("%s of %s failed: %s %s", action["kind"], vm.name, codes, message)
            elif now - action["at"] > self.config.operation_timeout_seconds:
                self._fail(record, action["kind"], now, ["OperationTimeout"], None, "operation did not finish")

    def _act(self, vm: VmConfig, record: dict, kind: str, now: float) -> None:
        try:
            url = self.compute.start(vm.resource_id) if kind == "start" else self.compute.deallocate(vm.resource_id)
        except ArmError as exc:
            record["last_action"] = {"kind": kind, "at": now, "status": "pending"}
            self._fail(record, kind, now, exc.codes, exc.status, exc.message)
            log.warning("%s of %s rejected: %s", kind, vm.name, exc)
            return
        record["last_action"] = {
            "kind": kind,
            "at": now,
            "status": "pending" if url else "succeeded",
        }
        record["operation_url"] = url
        log.info("%s of %s requested", kind, vm.name)

    def _reconcile(self, doc: dict, powers: dict, now: float, from_timer: bool) -> None:
        silent = now - float(doc.get("last_controller_contact") or 0) > self.config.controller_silence_limit_seconds
        for vm in self.config.vms:
            desired = doc["desired"].get(vm.name)
            if desired is None:
                continue
            record = self._record(doc, vm.name)
            action = record["last_action"]
            if action and action["status"] == "pending":
                continue
            power = powers.get(vm.name, ("unknown", None))[0]
            if desired == "running":
                if power in {"running", "starting"}:
                    continue
                failed_start = bool(action and action["kind"] == "start" and action["status"] == "failed")
                # Azure can report no power state after a failed allocation;
                # only then is an unknown state safe to retry.
                startable = power in {"deallocated", "stopped"} or (power == "unknown" and failed_start)
                if not startable or now < record["backoff_until"]:
                    continue
                if from_timer and silent:
                    log.info("not starting %s: controller silent beyond limit", vm.name)
                    continue
                self._act(vm, record, "start", now)
            elif power in {"running", "starting", "stopped"}:
                # "stopped" still holds (and bills) the allocation.
                self._act(vm, record, "deallocate", now)

    def _response(self, doc: dict, powers: dict, errors: list[str], now: float) -> dict:
        vms = []
        for vm in self.config.vms:
            record = self._record(doc, vm.name)
            power, location = powers.get(vm.name, ("unknown", None))
            vms.append({
                "name": vm.name,
                "location": location,
                "power_state": power,
                "desired": doc["desired"].get(vm.name),
                "last_action": record["last_action"],
                "backoff_until": record["backoff_until"],
            })
        return {
            "tenant": self.config.tenant,
            "epoch": doc["epoch"],
            "generation": doc["generation"],
            "observed_at": now,
            "vms": vms,
            "errors": errors,
        }
