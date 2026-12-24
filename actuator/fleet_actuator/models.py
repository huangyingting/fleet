"""Protocol constants and classification helpers.

The JSON shapes here mirror ``crates/fleet-common/src/actuator.rs``; keep the
field names in sync.
"""
from __future__ import annotations

POWER_STATES = {
    "running",
    "starting",
    "stopping",
    "stopped",
    "deallocating",
    "deallocated",
}
DESIRED_VALUES = {"running", "deallocated"}

# Spot capacity is unavailable right now; another region may have it.
CAPACITY_CODES = {
    "AllocationFailed",
    "OverconstrainedAllocationRequest",
    "OverconstrainedZonalAllocationRequest",
    "ZonalAllocationFailed",
    "SkuNotAvailable",
}
QUOTA_CODES = {
    "QuotaExceeded",
    "LowPriorityQuotaExceeded",
    "SpotQuotaExceeded",
}
TRANSIENT_CODES = {
    "InternalOperationError",
    "InternalServerError",
    "OperationPreempted",
    "Conflict",
    "RetryableError",
    "TooManyRequests",
    "OperationTimeout",
}


def normalize_power(statuses: list[dict] | None) -> str:
    """Map instance-view status codes such as ``PowerState/running``."""
    for status in statuses or []:
        code = str(status.get("code", ""))
        if code.startswith("PowerState/"):
            value = code.split("/", 1)[1].lower()
            return value if value in POWER_STATES else "unknown"
    return "unknown"


def classify_error(codes: list[str], status: int | None, message: str) -> str:
    """Return capacity | quota | transient | other."""
    lowered = message.lower()
    if any(code in CAPACITY_CODES for code in codes):
        return "capacity"
    if any(code in QUOTA_CODES for code in codes) or (
        "OperationNotAllowed" in codes and "quota" in lowered
    ):
        return "quota"
    if any(code in TRANSIENT_CODES for code in codes):
        return "transient"
    if status in {408, 409, 429} or (isinstance(status, int) and status >= 500):
        return "transient"
    # Some responses only carry the code inside the message text.
    if any(code in message for code in CAPACITY_CODES):
        return "capacity"
    if "quota" in lowered:
        return "quota"
    return "other"


def resource_id(subscription_id: str, resource_group: str, vm_name: str) -> str:
    return (
        f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}"
        f"/providers/Microsoft.Compute/virtualMachines/{vm_name}"
    )
