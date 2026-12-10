"""Stop-only drivers. An acknowledgement is NOT physical standstill feedback."""
from __future__ import annotations

import json
import os
import ssl
import urllib.request

from .storage import append_json


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Gateway redirects are forbidden")


def preflight(config):
    for target in config.targets:
        if target.driver == "https_gateway":
            token = os.environ.get(target.token_env, "")
            if len(token) < 32 or any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
                raise ValueError(f"{target.token_env} must be an ASCII bearer token of at least 32 characters")
            ssl.create_default_context(cafile=str(target.ca_file) if target.ca_file else None)


def request_stop(target, incident, mock_file):
    payload = {"schema_version": 1, "source": "armguard", "operation": "protective_stop",
               "request_id": incident["request_id"], "asset_id": target.asset_id,
               "reason_code": incident["reason"], "triggered_at": incident["triggered_at"]}
    if target.driver == "mock":
        # The shared append lock serializes mock writes. No robot communication.
        append_json(mock_file, {**payload, "simulation": True})
        return True
    context = ssl.create_default_context(cafile=str(target.ca_file) if target.ca_file else None)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                         urllib.request.HTTPSHandler(context=context))
    req = urllib.request.Request(target.url, data=json.dumps(payload).encode("utf-8"),
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Bearer " + os.environ[target.token_env]}, method="POST")
    with opener.open(req, timeout=target.timeout) as response:
        if response.status != 200:
            raise ValueError("Gateway did not acknowledge the stop request")
        body = response.read(4097)
        if len(body) > 4096:
            raise ValueError("Gateway response too large")
        ack = json.loads(body)
        if (not isinstance(ack, dict) or ack.get("request_id") != payload["request_id"]
                or ack.get("asset_id") != target.asset_id or ack.get("accepted") is not True):
            raise ValueError("Invalid gateway acknowledgement")
    return True
