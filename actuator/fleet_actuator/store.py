"""Durable actuator state with optimistic concurrency."""
from __future__ import annotations

import json
import threading
from typing import Protocol


class StateConflict(Exception):
    """Another writer changed the state since it was loaded."""


class StateStore(Protocol):
    def load(self) -> tuple[dict, str | None]:
        """Return (document, etag); a missing document is ({}, None)."""

    def save(self, document: dict, etag: str | None) -> str:
        """Write if unchanged since ``etag``; raise StateConflict otherwise."""


class MemoryStateStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._raw: bytes | None = None
        self._version = 0

    def load(self) -> tuple[dict, str | None]:
        with self._lock:
            if self._raw is None:
                return {}, None
            return json.loads(self._raw), str(self._version)

    def save(self, document: dict, etag: str | None) -> str:
        with self._lock:
            current = None if self._raw is None else str(self._version)
            if current != etag:
                raise StateConflict(f"expected {etag}, found {current}")
            self._raw = json.dumps(document).encode()
            self._version += 1
            return str(self._version)


class BlobStateStore:
    """One JSON Blob guarded by ETags; identity-based auth only."""

    def __init__(self, account_url: str, container: str, blob: str, credential):
        from azure.storage.blob import BlobClient

        self._client = BlobClient(account_url, container, blob, credential=credential)

    def load(self) -> tuple[dict, str | None]:
        from azure.core.exceptions import ResourceNotFoundError

        try:
            downloader = self._client.download_blob()
        except ResourceNotFoundError:
            return {}, None
        document = json.loads(downloader.readall())
        if not isinstance(document, dict):
            raise ValueError("actuator state is not a JSON object")
        return document, downloader.properties.etag

    def save(self, document: dict, etag: str | None) -> str:
        from azure.core import MatchConditions
        from azure.core.exceptions import ResourceExistsError, ResourceModifiedError

        data = json.dumps(document, separators=(",", ":")).encode()
        try:
            if etag is None:
                result = self._client.upload_blob(data, overwrite=False)
            else:
                result = self._client.upload_blob(
                    data, overwrite=True, etag=etag, match_condition=MatchConditions.IfNotModified
                )
        except (ResourceExistsError, ResourceModifiedError) as exc:
            raise StateConflict(str(exc)) from exc
        return result["etag"]
