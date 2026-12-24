"""Actuator configuration from the ``FLEET_ACTUATOR_CONFIG_JSON`` setting."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .models import resource_id

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_GUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class VmConfig:
    name: str
    subscription_id: str
    resource_group: str
    vm_name: str

    @property
    def resource_id(self) -> str:
        return resource_id(self.subscription_id, self.resource_group, self.vm_name)


@dataclass(frozen=True)
class Config:
    tenant: str
    vms: tuple[VmConfig, ...]
    # After this long without controller contact the timer stops starting
    # VMs (it still deallocates), so an abandoned fleet does not run forever.
    controller_silence_limit_seconds: int = 86400
    start_backoff_initial_seconds: int = 120
    start_backoff_max_seconds: int = 1800
    # A start/deallocate still unresolved after this long is treated as failed.
    operation_timeout_seconds: int = 1800
    by_name: dict = field(default_factory=dict, compare=False)

    def vm(self, name: str) -> VmConfig | None:
        return self.by_name.get(name)


def _positive_int(raw: dict, key: str, default: int) -> int:
    value = raw.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ConfigError(f"{key} must be a positive integer")
    return value


def parse_config(raw_json: str) -> Config:
    try:
        raw = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("configuration must be an object")
    tenant = raw.get("tenant")
    if not isinstance(tenant, str) or not _NAME_RE.match(tenant):
        raise ConfigError("tenant must be a short name")
    vms = []
    names = set()
    targets = set()
    for entry in raw.get("vms") or []:
        if not isinstance(entry, dict):
            raise ConfigError("each vm must be an object")
        vm = VmConfig(
            name=str(entry.get("name", "")),
            subscription_id=str(entry.get("subscription_id", "")),
            resource_group=str(entry.get("resource_group", "")),
            vm_name=str(entry.get("vm_name") or entry.get("name", "")),
        )
        if not _NAME_RE.match(vm.name):
            raise ConfigError(f"invalid vm name {vm.name!r}")
        if not _GUID_RE.match(vm.subscription_id):
            raise ConfigError(f"vm {vm.name}: invalid subscription_id")
        if not vm.resource_group or not _NAME_RE.match(vm.vm_name):
            raise ConfigError(f"vm {vm.name}: invalid resource group or vm_name")
        if vm.name in names:
            raise ConfigError(f"duplicate vm name {vm.name}")
        if vm.resource_id.lower() in targets:
            raise ConfigError(f"duplicate Azure VM {vm.resource_id}")
        names.add(vm.name)
        targets.add(vm.resource_id.lower())
        vms.append(vm)
    if not vms:
        raise ConfigError("at least one vm is required")
    config = Config(
        tenant=tenant,
        vms=tuple(vms),
        controller_silence_limit_seconds=_positive_int(raw, "controller_silence_limit_seconds", 86400),
        start_backoff_initial_seconds=_positive_int(raw, "start_backoff_initial_seconds", 120),
        start_backoff_max_seconds=_positive_int(raw, "start_backoff_max_seconds", 1800),
        operation_timeout_seconds=_positive_int(raw, "operation_timeout_seconds", 1800),
    )
    if config.start_backoff_max_seconds < config.start_backoff_initial_seconds:
        raise ConfigError("start_backoff_max_seconds must be >= start_backoff_initial_seconds")
    config.by_name.update({vm.name: vm for vm in vms})
    return config
