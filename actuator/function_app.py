"""Azure Functions entry points for the Fleet actuator (one per tenant).

HTTP routes require a function key; the platform access restriction admits
only the gateway's public IP. The timer re-applies the last desired state
when the controller is unreachable.
"""
from __future__ import annotations

import json
import logging
import os
import threading

import azure.functions as func

from fleet_actuator.arm import ArmCompute
from fleet_actuator.config import parse_config
from fleet_actuator.core import Actuator, RequestError
from fleet_actuator.store import BlobStateStore

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)
log = logging.getLogger("fleet.actuator")

_MAX_BODY = 256 * 1024
_actuator: Actuator | None = None
_lock = threading.Lock()


def actuator() -> Actuator:
    global _actuator
    with _lock:
        if _actuator is None:
            from azure.identity import ManagedIdentityCredential

            credential = ManagedIdentityCredential()
            config = parse_config(os.environ["FLEET_ACTUATOR_CONFIG_JSON"])
            store = BlobStateStore(
                os.environ["FLEET_STATE_ACCOUNT_URL"],
                os.environ.get("FLEET_STATE_CONTAINER", "actuator-state"),
                os.environ.get("FLEET_STATE_BLOB", "state.json"),
                credential,
            )
            _actuator = Actuator(config, ArmCompute(credential), store)
        return _actuator


def _json(body: dict, status: int = 200) -> func.HttpResponse:
    return func.HttpResponse(json.dumps(body), status_code=status, mimetype="application/json")


def _handle(call) -> func.HttpResponse:
    try:
        return _json(call())
    except RequestError as exc:
        return _json(exc.body, exc.status)
    except Exception:  # noqa: BLE001 - never leak internals to callers
        log.exception("actuator request failed")
        return _json({"error": "internal_error", "message": "see actuator logs"}, 500)


@app.route(route="v1/states", methods=["GET"])
def states(req: func.HttpRequest) -> func.HttpResponse:
    return _handle(lambda: actuator().states())


@app.route(route="v1/desired", methods=["PUT"])
def desired(req: func.HttpRequest) -> func.HttpResponse:
    raw = req.get_body()
    if len(raw) > _MAX_BODY:
        return _json({"error": "too_large", "message": "body too large"}, 413)
    try:
        body = json.loads(raw)
    except ValueError:
        return _json({"error": "invalid_request", "message": "body must be JSON"}, 400)
    return _handle(lambda: actuator().put_desired(body))


@app.timer_trigger(schedule="%FLEET_RECONCILE_SCHEDULE%", arg_name="timer", run_on_startup=False)
def reconcile(timer: func.TimerRequest) -> None:
    result = actuator().timer()
    log.info(
        "timer reconcile epoch=%s generation=%s errors=%s",
        result["epoch"], result["generation"], result["errors"],
    )
