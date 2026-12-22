"""Minimal Azure Resource Manager client for VM power operations.

Plain REST keeps cold starts fast and exposes the async-operation URL, which
lets start failures (reported asynchronously by ARM) be resolved later
without blocking a Function invocation on a long-running operation.
"""
from __future__ import annotations

import threading
import time
from typing import Protocol

import requests

from .models import normalize_power

ARM = "https://management.azure.com"
API_VERSION = "2024-07-01"
_TIMEOUT = 20


class ArmError(Exception):
    def __init__(self, status: int | None, codes: list[str], message: str):
        super().__init__(f"{status} {codes}: {message}")
        self.status = status
        self.codes = codes
        self.message = message


class Compute(Protocol):
    def list_power_states(self, subscription_id: str) -> dict[str, tuple[str, str | None]]:
        """Map lower-cased VM resource ID to (power state, location)."""

    def start(self, resource_id: str) -> str | None:
        """Begin a start; return the async-operation URL (None if done)."""

    def deallocate(self, resource_id: str) -> str | None:
        """Begin a deallocation; return the async-operation URL."""

    def operation_status(self, url: str) -> tuple[str, list[str], str]:
        """Return (status, error codes, error message) of an operation."""


def _error_codes(error: dict | None) -> list[str]:
    codes: list[str] = []
    pending = [error]
    while pending:
        item = pending.pop()
        if not isinstance(item, dict):
            continue
        if item.get("code"):
            codes.append(str(item["code"]))
        pending.extend(item.get("details") or [])
    return codes


def _raise_for(response: requests.Response) -> None:
    if response.status_code < 400:
        return
    try:
        error = response.json().get("error")
    except ValueError:
        error = None
    message = (error or {}).get("message") or response.text[:500]
    raise ArmError(response.status_code, _error_codes(error), str(message)[:500])


class ArmCompute:
    def __init__(self, credential):
        self._credential = credential
        self._token: str | None = None
        self._expires = 0.0
        self._lock = threading.Lock()
        self._session = requests.Session()

    def _headers(self) -> dict[str, str]:
        with self._lock:
            if self._token is None or time.time() > self._expires - 300:
                token = self._credential.get_token(f"{ARM}/.default")
                self._token, self._expires = token.token, float(token.expires_on)
            return {"Authorization": f"Bearer {self._token}"}

    def _request(self, method: str, url: str) -> requests.Response:
        try:
            response = self._session.request(method, url, headers=self._headers(), timeout=_TIMEOUT)
        except requests.RequestException as exc:
            raise ArmError(None, ["RequestFailed"], str(exc)[:500]) from exc
        _raise_for(response)
        return response

    def list_power_states(self, subscription_id: str) -> dict[str, tuple[str, str | None]]:
        url = (
            f"{ARM}/subscriptions/{subscription_id}/providers/Microsoft.Compute/virtualMachines"
            f"?api-version={API_VERSION}&statusOnly=true"
        )
        result: dict[str, tuple[str, str | None]] = {}
        while url:
            body = self._request("GET", url).json()
            for vm in body.get("value", []):
                statuses = (vm.get("properties") or {}).get("instanceView", {}).get("statuses")
                result[str(vm.get("id", "")).lower()] = (normalize_power(statuses), vm.get("location"))
            url = body.get("nextLink")
        return result

    def _begin(self, resource_id: str, action: str) -> str | None:
        response = self._request("POST", f"{ARM}{resource_id}/{action}?api-version={API_VERSION}")
        if response.status_code == 200:
            return None
        return response.headers.get("Azure-AsyncOperation") or response.headers.get("Location")

    def start(self, resource_id: str) -> str | None:
        return self._begin(resource_id, "start")

    def deallocate(self, resource_id: str) -> str | None:
        return self._begin(resource_id, "deallocate")

    def operation_status(self, url: str) -> tuple[str, list[str], str]:
        if not url.startswith(f"{ARM}/"):
            raise ArmError(None, ["InvalidOperationUrl"], "operation URL is not an ARM URL")
        response = self._request("GET", url)
        if response.status_code == 202:
            return "InProgress", [], ""
        try:
            body = response.json()
        except ValueError:
            body = {}
        status = str(body.get("status") or ("Succeeded" if response.status_code == 200 else "InProgress"))
        error = body.get("error")
        return status, _error_codes(error), str((error or {}).get("message", ""))[:500]
