"""In-memory stand-in for Azure Compute, used by tests and the dev server.

``start`` and ``deallocate`` complete after configurable delays; failures
and evictions can be injected. Optional hooks let the dev server launch and
stop real local processes standing in for VMs.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from .arm import ArmError


@dataclass
class FakeVm:
    resource_id: str
    location: str
    power: str = "deallocated"
    transition_at: float = 0.0
    target: str | None = None


@dataclass
class FakeCompute:
    clock: Callable[[], float] = time.time
    start_delay: float = 0.0
    deallocate_delay: float = 0.0
    vms: dict[str, FakeVm] = field(default_factory=dict)
    # resource id (lower) → error code for the next start's async result
    fail_next_start: dict[str, str] = field(default_factory=dict)
    on_running: Callable[[str], None] | None = None
    on_stopped: Callable[[str], None] | None = None
    calls: list[tuple[str, str]] = field(default_factory=list)
    _ops: dict[str, tuple[str, list[str], str]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, resource_id: str, location: str = "japaneast", power: str = "deallocated") -> None:
        self.vms[resource_id.lower()] = FakeVm(resource_id, location, power)

    def _settle(self, vm: FakeVm) -> None:
        if vm.target and self.clock() >= vm.transition_at:
            vm.power, vm.target = vm.target, None
            hook = self.on_running if vm.power == "running" else self.on_stopped
            if hook:
                hook(vm.resource_id)

    def list_power_states(self, subscription_id: str) -> dict[str, tuple[str, str | None]]:
        with self._lock:
            result = {}
            for key, vm in self.vms.items():
                self._settle(vm)
                if f"/subscriptions/{subscription_id.lower()}/" in key:
                    result[key] = (vm.power, vm.location)
            return result

    def _vm(self, resource_id: str) -> FakeVm:
        vm = self.vms.get(resource_id.lower())
        if vm is None:
            raise ArmError(404, ["ResourceNotFound"], f"{resource_id} not found")
        return vm

    def start(self, resource_id: str) -> str | None:
        with self._lock:
            self.calls.append(("start", resource_id))
            vm = self._vm(resource_id)
            op = f"https://management.azure.com/fake-op/{len(self._ops)}"
            code = self.fail_next_start.pop(resource_id.lower(), None)
            if code:
                self._ops[op] = ("Failed", [code], f"{code}: injected failure")
                vm.power = "deallocated"
                return op
            self._ops[op] = ("Succeeded", [], "")
            vm.power, vm.target, vm.transition_at = "starting", "running", self.clock() + self.start_delay
            self._settle(vm)
            return op

    def deallocate(self, resource_id: str) -> str | None:
        with self._lock:
            self.calls.append(("deallocate", resource_id))
            vm = self._vm(resource_id)
            op = f"https://management.azure.com/fake-op/{len(self._ops)}"
            self._ops[op] = ("Succeeded", [], "")
            vm.power, vm.target, vm.transition_at = "deallocating", "deallocated", self.clock() + self.deallocate_delay
            self._settle(vm)
            return op

    def evict(self, resource_id: str) -> None:
        """Spot eviction: the platform deallocates the VM."""
        with self._lock:
            vm = self._vm(resource_id)
            vm.power, vm.target = "deallocated", None
            if self.on_stopped:
                self.on_stopped(vm.resource_id)

    def operation_status(self, url: str) -> tuple[str, list[str], str]:
        with self._lock:
            return self._ops.get(url, ("InProgress", [], ""))
