"""One explicit owner decision controls two independently authenticated roles."""
from contextlib import closing
import json
from pathlib import Path
import sys
import time
import uuid

from metering_lab import wait_usage

# Reuse the strict TLS client and observations from the bounded mixed-load lab.
sys.path.insert(0, str(Path(__file__).resolve().parent / "load"))
from workspace import Client
from observe import check, metrics, revocations


def issue(api, ids):
    body = dict(**ids, purpose="terminal", terminal=dict(cols=137, rows=43))
    key = {"Idempotency-Key": str(uuid.uuid4())}
    return api.call("POST", "sessions", 201, body, **key), key, body


def denied(api, ids):
    for endpoint, code, body in (
        ("sessions", "session_denied", dict(**ids, purpose="terminal",
                                           terminal=dict(cols=137, rows=43))),
        ("transfers", "transfer_denied", dict(**ids, operation="list", path="")),
    ):
        check(api.call("GET", endpoint + "/capabilities", 200) == {"items": []}, "unexpected_role")
        result = api.call("POST", endpoint, 403, body, **{"Idempotency-Key": str(uuid.uuid4())})
        check(result == {"error": {"code": code}}, "unexpected_access")


def exercise_review(stack, api, ids, directory, admin, files, metered):
    client = Client(stack, directory)
    path = "host-keys/" + ids["device_id"]
    review = api.call("GET", path, 200)
    target = review["target"]
    expected = json.loads((directory / "account.json").read_bytes())["expected_host_fingerprint"]
    check(review == dict(target=target, source="operator", previous=None, version=1, state="pending")
          and target["fingerprint"] == expected and target["algorithm"] == "ssh-ed25519"
          and target["host"] == "127.0.0.1" and all(target[k] == v for k, v in ids.items()),
          "review_profile")

    def decision(action, version, value=target, expected_status=200):
        response = api.call("PUT", path, expected_status, dict(target=value, action=action),
                            **{"If-Match": f'"{version}"'})
        if expected_status == 412:
            check(response == {"error": {"code": "version_conflict"}}, "stale_decision")
            return
        state = "trusted" if action == "confirm" else "revoked"
        check(response == dict(review, version=version+1, state=state)
              and api.call("GET", path, 200) == response, "decision_not_durable")

    denied(api, ids)
    decision("confirm", 1, {**target, "identity_version": target["identity_version"]+1}, 412)
    denied(api, ids)
    decision("confirm", 1)
    decision("confirm", 1, expected_status=412)
    check(files.ready(api, ids), "files_not_available")
    live, _, _ = issue(api, ids)
    client.call("open", grant=live)
    client.call("probe")
    pending, key, request = issue(api, ids)
    old_file = files.issue(api, ids, "list", "")
    data = bytes(range(256)) * 1024
    name = "Notes/withdrawn.bin"
    upload = files.issue(api, ids, "upload", name, len(data)+1)
    with closing(files.connection()) as connection:
        connection.putrequest("PUT", files.route(upload))
        connection.putheader("Authorization", "Bearer " + upload["ticket"])
        connection.putheader("Content-Length", str(len(data)+1))
        connection.putheader("Content-Type", "application/octet-stream")
        connection.putheader("Origin", "https://localhost:5173")
        connection.endheaders(data)
        files.wait_for(api, upload, "streaming", len(data))
        client.call("probe")
        client.call("arm", id=live["session_id"])
        decision("revoke", 2)
        connection.sock.settimeout(5)
        files.response(connection, upload, 403)
        first = client.call("closed", id=live["session_id"])
    denied(api, ids)
    status = files.wait_for(api, upload, "cancelled", len(data))
    temporary = list((files.root / "Notes").glob(f'.dn7-upload-{upload["transfer_id"]}-*'))
    check(status["cleanup_pending"] and not (files.root / name).exists()
          and len(temporary) == 1 and temporary[0].read_bytes() == data, "file_published")
    files.wait_for(api, old_file, "cancelled", 0)
    history = api.call("POST", "sessions/status", 200, request, **key)
    check(history["session_id"] == pending["session_id"] and history["state"] == "failed"
          and "ticket" not in history, "old_terminal_ticket")
    if metered:
        wait_usage(api, (first["upload"]+len(data), first["download"], 4100, 0))

    decision("confirm", 1, expected_status=412)
    decision("confirm", 3)
    files.request(old_file, expected=403)
    check(api.call("POST", "sessions/status", 200, request, **key) == history, "ticket_revived")
    new, _, _ = issue(api, ids)
    client.call("open", grant=new)
    client.call("probe")
    client.call("arm", id=new["session_id"])
    api.call("DELETE", "sessions/" + new["session_id"], 204)
    second = client.call("closed", id=new["session_id"])
    client.finish()
    read = files.issue(api, ids, "download", "welcome.txt")
    check(files.request(read) == b"DN7\n", "wrong_file")
    files.wait_for(api, read, "succeeded", 4)
    total_up = first["upload"] + second["upload"] + len(data)
    total_down = first["download"] + second["download"] + 4
    if metered:
        wait_usage(api, (total_up, total_down, 4100, 0))
    for role, port, count in (("terminal", admin, 2), ("file", files.admin, 1)):
        until = time.monotonic()+5
        while True:
            values = metrics(port)
            if values["dn7_" + role + "_slots_used"] == 0:
                break
            check(time.monotonic() < until, "unreleased_owner")
            time.sleep(0.02)
        revocations(values, count)
    api.call("POST", "auth/logout", 204)
    api.call("GET", path, 401)
    print("Verified host key review, PTY plus SFTP withdrawal and fresh authorization",
          total_up, "B up,", total_down, "B down, metered =", metered, flush=True)
