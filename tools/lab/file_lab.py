"""File-role provisioning for local DN7 integration tests. No production paths."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPSConnection, HTTPConnection
import base64
import hashlib
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import time
import uuid

from openssh import run

LOOPBACK = "127.0.0.1"
LIMIT = 10 * 1024 * 1024


def prepare_target(work, source, extra):
    server = next((path for path in ("/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server",
                                    "/usr/libexec/openssh/sftp-server") if Path(path).is_file()), None)
    if not server:
        raise RuntimeError("OpenSSH sftp-server required")
    (source / "file-endpoints.json").write_text(json.dumps(extra))
    root = work / "files"
    root.mkdir(mode=0o700)
    (root / "Notes").mkdir(mode=0o700)
    (root / "Notes" / "欢迎.txt").write_bytes("第七网络\n".encode("utf-8"))
    (root / "welcome.txt").write_bytes(b"DN7\n")
    # The test daemon is loopback-only with a per-run key and no forwarding.
    # -d selects the initial directory. It does not provide a chroot.
    allowed = "open,close,read,write,stat,lstat,fstat,opendir,readdir,remove,realpath,hardlink,fsync,limits"
    args = [server, "-d", str(root), "-u", "077", "-p", allowed]
    return ("import os\n"
            "if os.environ.get('SSH_ORIGINAL_COMMAND') == 'internal-sftp':\n"
            f"    os.execv({server!r}, {args!r})\n")


def binding_ref(reg, cfg, binding, scope, root, public_key):
    """Reproduce Core's static file enrollment reference from one trusted snapshot."""
    def digest(fields):
        raw = json.dumps(fields, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")
    local = digest(["dn7.file.local.v1", root, public_key])
    names = {"list": 1, "download": 2, "upload": 4}
    operations = scope["operations"]
    if not operations or len(set(operations)) != len(operations):
        raise RuntimeError("ambiguous file policy")
    mask = sum(names[op] for op in operations)
    common = digest([
        "dn7.file.binding.v1",
        [reg["relay_id"], reg["instance_id"], cfg["terminal"], cfg["control"], cfg["web_origin"]],
        [binding["device_id"], str(binding["device_version"]), binding["identity_id"],
         str(binding["identity_version"])],
        [binding["host"], str(binding["port"]), binding["username"], binding["kind"],
         binding["algorithm"], binding["fingerprint"]],
        [binding["budget_ref"], mask, scope["max_bytes"]], local,
    ])
    return f"f1.{local}.{common}"


class FileLab:
    """Independent identity, control listener, TLS endpoint and signer."""
    def __init__(self, stack, work, bindir, source, client, policy, admission):
        self.root = work / "files"
        self.port, self.admin, control = json.loads((source / "file-endpoints.json").read_text())
        self.origin = f"https://{LOOPBACK}:{self.port}"
        self.secret_dir = work / "file-lab"
        run([bindir / "lab-init", "--web", self.secret_dir])
        # Both signers use the same ephemeral SSH identity for this device.
        # Neither signer nor role shares a control private key.
        shutil.copyfile(source / "test-user.key", self.secret_dir / "test-user.key")
        self.policy = work / "file-server"
        self.policy.mkdir(mode=0o700)
        self.node = Path(stack.enter_context(tempfile.TemporaryDirectory(
            prefix="dn7-files-", dir="/tmp"))).resolve()
        for name in ("control.der", "control.key", "control-ca.der", "instance.der"):
            shutil.copyfile(self.secret_dir / name, self.policy / name)
        for name in ("instance.id", "instance.der", "instance.key", "control-ca.der",
                     "terminal.der", "terminal.key"):
            shutil.copyfile(self.secret_dir / name, self.node / name)
        for name, target in (("terminal.der", "transfer.der"), ("web-ca.der", "transfer-ca.der")):
            shutil.copyfile(self.secret_dir / name, client / target)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_verify_locations(cadata=(client / "transfer-ca.der").read_bytes())
        instance = (self.node / "instance.id").read_text()
        reg = dict(relay_id=policy["relay_id"], instance_id=instance)
        if reg["instance_id"] == policy["instance_id"]:
            raise RuntimeError("file identity must be independent")
        address = f"{LOOPBACK}:{self.port}"
        ctrl = f"{LOOPBACK}:{control}"
        node = dict(relay_id=reg["relay_id"], terminal=address, control=ctrl,
                    admin=f"{LOOPBACK}:{self.admin}", web_origin="https://localhost:5173", max_sessions=16)
        (self.node / "node.json").write_text(json.dumps(node))
        (self.node / "admission.json").write_text(json.dumps(dict(**reg, bindings=admission["bindings"])))
        binding, = policy["bindings"]
        scope = dict(operations=["list", "download", "upload"], max_bytes=str(LIMIT))
        public_key = admission["bindings"][0]["public_key"]
        scope["root_ref"] = binding_ref(reg, node, binding, scope, str(self.root), public_key)
        authority = dict(**reg, control=ctrl, data=address, bindings=[dict(**binding, **scope)])
        roots = dict(bindings=[dict(**scope, root=str(self.root), device_id=binding["device_id"],
                                    identity_version=binding["identity_version"])])
        (self.node / "files.json").write_text(json.dumps(roots))
        (self.policy / "transfer.json").write_text(json.dumps(authority))

    def reject_drift(self, bindir):
        """A changed local policy must fail before claiming a boot or asking Server."""
        for filename, field, replacement in (
                ("files.json", "root", str(self.root / "Notes")),
                ("files.json", "operations", ["list"]),
                ("files.json", "max_bytes", str(LIMIT - 1)),
                ("admission.json", "username", "wrong-user"),
                ("admission.json", "budget_ref", "another-budget")):
            config = self.node / filename
            original = config.read_bytes()
            changed = json.loads(original)
            changed["bindings"][0][field] = replacement
            try:
                config.write_text(json.dumps(changed))
                result = subprocess.run([bindir / "dn7-relay", "--local-files", self.node],
                                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, timeout=5)
                if result.returncode != 1 or (self.node / "instance.claimed").exists():
                    raise RuntimeError("unapproved file setting accepted")
            finally:
                config.write_bytes(original)
        print("Verified independently altered file enrollment is refused before boot", flush=True)

    def role_ready(self):
        with closing(HTTPConnection(LOOPBACK, self.admin, timeout=1)) as http:
            try:
                http.request("GET", "/readyz")
                if http.getresponse().status != 200:
                    return False
            except OSError:
                return False
        return True

    def ready(self, api, ids):
        if not self.role_ready():
            return False
        items = api.call("GET", "transfers/capabilities", 200)["items"]
        return (len(items) == 1 and items[0]["device_id"] == ids["device_id"]
                and items[0]["identity_id"] == ids["identity_id"]
                and items[0]["relay_origin"] == self.origin
                and set(items[0]["operations"]) == {"list", "download", "upload"}
                and items[0]["max_bytes"] == str(LIMIT))

    def issue(self, api, ids, op, path, length=None):
        create = dict(**ids, operation=op, path=path)
        if length is not None:
            create["upload_bytes"] = str(length)
        key = {"Idempotency-Key": str(uuid.uuid4())}
        grant = api.call("POST", "transfers", 201, create, **key)
        tid = grant["transfer_id"]
        if (str(uuid.UUID(tid, version=4)) != tid or grant["operation"] != op
                or grant["relay_url"] != f"{self.origin}/transfer/v1/{op}/{tid}"):
            raise RuntimeError("unexpected file destination")
        status = api.call("POST", "transfers/status", 200, create, **key)
        if (status["transfer_id"] != tid or status["phase"] != "pending"
                or "ticket" in status or "relay_url" in status):
            raise RuntimeError("creation recovery must return status only")
        return grant

    @staticmethod
    def wait_for(api, grant, phase, count=None):
        end = time.monotonic() + 8
        while time.monotonic() < end:
            status = api.call("GET", "transfers/" + grant["transfer_id"], 200)
            if status["phase"] == phase and (count is None or status["confirmed_bytes"] == str(count)):
                return status
            if status["phase"] in ("failed", "cancelled", "succeeded", "uncertain"):
                break
            time.sleep(0.025)
        raise RuntimeError(f"transfer not in expected state {phase}")

    def connection(self):
        return HTTPSConnection(LOOPBACK, self.port, timeout=15, context=self.context)

    @staticmethod
    def route(grant):
        return "/transfer/v1/" + grant["operation"] + "/" + grant["transfer_id"]

    def request(self, grant, body=None, *, expected=200, extra=None):
        method = "PUT" if body is not None else "GET"
        headers = {"Authorization": "Bearer " + grant["ticket"], "Origin": "https://localhost:5173"}
        if body is not None:
            headers["Content-Type"] = "application/octet-stream"
        if extra:
            headers.update(extra)
        with closing(self.connection()) as conn:
            conn.request(method, self.route(grant), headers=headers, body=body)
            return self.response(conn, grant, expected)

    @staticmethod
    def response(conn, grant, expected=200):
        reply = conn.getresponse()
        raw = reply.read(LIMIT + 1)
        accepted = expected if isinstance(expected, tuple) else (expected,)
        if (reply.status not in accepted or len(raw) > LIMIT
                or reply.getheader("Content-Length") != str(len(raw))
                or reply.getheader("Content-Encoding") or reply.getheader("Set-Cookie")
                or reply.getheader("Access-Control-Allow-Origin") != "https://localhost:5173"
                or reply.getheader("Access-Control-Allow-Credentials")
                or "no-store" not in reply.getheader("Cache-Control", "")):
            raise RuntimeError(f"unexpected file response ({reply.status}, expected {expected})")
        if reply.status != 200:
            codes = {400: "invalid_request", 403: "transfer_denied",
                     409: "transfer_failed", 503: "transfer_unavailable"}
            if (reply.status not in codes or json.loads(raw) != {"error": {"code": codes[reply.status]}}
                    or grant["ticket"].encode() in raw):
                raise RuntimeError("unexpected or unredacted failure")
            return
        if reply.getheader("X-DN7-Transfer-Id") != grant["transfer_id"]:
            raise RuntimeError("different transfer")
        if grant["operation"] == "download":
            if reply.getheader("Content-Type") != "application/octet-stream":
                raise RuntimeError("unexpected content type")
            return raw
        obj = json.loads(raw)
        if reply.getheader("Content-Type") != "application/json" or obj["transfer_id"] != grant["transfer_id"]:
            raise RuntimeError("unexpected metadata")
        return obj

    def preflight(self, grant):
        headers = {"Origin": "https://localhost:5173", "Access-Control-Request-Method": "PUT",
                   "Access-Control-Request-Headers": "authorization,content-type"}
        with closing(self.connection()) as conn:
            conn.request("OPTIONS", self.route(grant), headers=headers)
            reply = conn.getresponse()
            if (reply.status != 204 or reply.read() or reply.getheader("Access-Control-Allow-Credentials")
                    or reply.getheader("Access-Control-Allow-Origin") != headers["Origin"]
                    or reply.getheader("Content-Length") is not None
                    or "authorization" not in reply.getheader("Access-Control-Allow-Headers", "").lower()):
                raise RuntimeError("unexpected preflight result")

    def paused_upload(self, api, ids, name, task=None, *, logout=False):
        first = bytes(range(256)) * 1024
        tail = b"\x00DN7\xff"
        grant = self.issue(api, ids, "upload", name, len(first) + len(tail))
        with closing(self.connection()) as conn:
            conn.putrequest("PUT", self.route(grant))
            conn.putheader("Authorization", "Bearer " + grant["ticket"])
            conn.putheader("Content-Length", str(len(first) + len(tail)))
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Origin", "https://localhost:5173")
            conn.endheaders(first)
            self.wait_for(api, grant, "streaming", len(first))
            if (self.root / name).exists():
                raise RuntimeError("premature publication")
            if task:
                # Open, resize and terminate a distinct PTY while upload is stalled.
                task()
                conn.send(tail)
                status = self.response(conn, grant)
                final = self.wait_for(api, grant, "succeeded", len(first) + len(tail))
                if status != final or (self.root / name).read_bytes() != first + tail:
                    raise RuntimeError("terminal closure affected a file upload")
                return len(first) + len(tail)
            if logout:
                api.call("POST", "auth/logout", 204)
            else:
                stopped = api.call("DELETE", "transfers/" + grant["transfer_id"], 200)
                if stopped["phase"] != "cancelled" or not stopped["cleanup_pending"]:
                    raise RuntimeError("expected pre-commit cancellation")
            # Do not send more body bytes. Revocation must cancel the blocked read.
            conn.sock.settimeout(4)
            self.response(conn, grant, 403)
            if (self.root / name).exists():
                raise RuntimeError("cancelled task published a file")
            orphan = list(self.root.glob(f'.dn7-upload-{grant["transfer_id"]}-*'))
            if len(orphan) != 1 or orphan[0].read_bytes() != first:
                raise RuntimeError("orphaned upload is not attributable to its stopped task")
            if not logout:
                self.wait_for(api, grant, "cancelled", len(first))
            return len(first)

    def totals(self, upload, download):
        with closing(HTTPConnection(LOOPBACK, self.admin, timeout=2)) as conn:
            conn.request("GET", "/metrics")
            response = conn.getresponse()
            rows = response.read(8192).decode("ascii").splitlines()
            if response.status != 200:
                raise RuntimeError("file metrics unavailable")
        for direction, n in (("upload", upload), ("download", download)):
            for key, count in (("confirmed_total", n), ("pending", 0), ("unknown", 0)):
                row = f'dn7_payload_bytes_{key}{{direction="{direction}"}} {count}'
                if rows.count(row) != 1:
                    raise RuntimeError(f"incorrect {direction} {key} file usage")
        print(f"Verified SFTP file bytes: {upload} up, {download} down")

    def check_renewal(self, api, ids, on_progress=None):
        # Outlast the 30 s ticket and 60 s initial lease with bounded progress.
        unused = self.issue(api, ids, "list", "")
        segment = bytes(range(256)) * 1024
        total = len(segment) * 6
        grant = self.issue(api, ids, "upload", "renewed.dat", total)
        with closing(self.connection()) as conn:
            conn.putrequest("PUT", self.route(grant))
            conn.putheader("Authorization", "Bearer " + grant["ticket"])
            conn.putheader("Content-Length", str(total))
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Origin", "https://localhost:5173")
            conn.endheaders(segment)
            self.wait_for(api, grant, "streaming", len(segment))
            for part in range(2, 7):
                time.sleep(13)
                conn.send(segment)
                if part != 6:
                    self.wait_for(api, grant, "streaming", part * len(segment))
                    if on_progress is not None:
                        on_progress(part, len(segment))
            final = self.response(conn, grant)
        if (self.wait_for(api, grant, "succeeded", total) != final
                or (self.root / "renewed.dat").read_bytes() != segment * 6):
            raise RuntimeError("lease renewal did not preserve transfer")
        self.request(unused, expected=403)
        print("Verified live lease renewals and unused ticket expiry", flush=True)
        return total

    def competing_creates(self, api, ids):
        name = "Notes/first-writer.dat"
        blocks = [b"A" * 65536, b"B" * 65536]
        grants = [self.issue(api, ids, "upload", name, len(data)) for data in blocks]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(self.request, grants, blocks))
        phases = [item["phase"] for item in results]
        if sorted(phases) != ["failed", "succeeded"]:
            raise RuntimeError("competing upload must have a single winner")
        for grant, result, block in zip(grants, results, blocks):
            if result["cleanup_pending"] or self.wait_for(api, grant, result["phase"], len(block)) != result:
                raise RuntimeError("competing upload was not durably settled")
        if (self.root / name).read_bytes() != blocks[phases.index("succeeded")]:
            raise RuntimeError("wrong upload published")
        return sum(map(len, blocks))

    def denied_or_interrupted(self, api, ids):
        bad = self.issue(api, ids, "upload", "wrong-length.dat", 8)
        self.request(bad, b"bad", expected=403)
        self.wait_for(api, bad, "failed", 0)
        if (self.root / "wrong-length.dat").exists():
            raise RuntimeError("wrong size upload published")

        link = self.root / "link"
        link.symlink_to(self.root / "Notes")
        try:
            for operation, path in (("list", "link"), ("download", "link/欢迎.txt"),
                                    ("upload", "link/forbidden.txt")):
                data = b"" if operation == "upload" else None
                bad = self.issue(api, ids, operation, path, 0 if data is not None else None)
                self.request(bad, data, expected=409)
                final = self.wait_for(api, bad, "failed", 0)
                if final["cleanup_pending"]:
                    raise RuntimeError("pre-open rejection cannot leave a staging file")
        finally:
            link.unlink()
        if (self.root / "Notes" / "forbidden.txt").exists():
            raise RuntimeError("link followed during upload")

        short = self.issue(api, ids, "upload", "short.dat", 8192)
        with closing(self.connection()) as conn:
            conn.putrequest("PUT", self.route(short))
            for key, value in (("Authorization", "Bearer " + short["ticket"]),
                               ("Content-Length", "8192"), ("Content-Type", "application/octet-stream"),
                               ("Origin", "https://localhost:5173")):
                conn.putheader(key, value)
            conn.endheaders(b"short")
            self.wait_for(api, short, "streaming")
        final = self.wait_for(api, short, "failed", 0)
        if (final["cleanup_pending"] or (self.root / "short.dat").exists()
                or any(self.root.glob(f'.dn7-upload-{short["transfer_id"]}-*'))):
            raise RuntimeError("short body must not publish a file or skip authorized cleanup")
        print("Verified early disconnect, size mismatch and no symlink following", flush=True)

    def exercise(self, api, ids, terminal, *, long_run=False):
        listing = self.issue(api, ids, "list", "")
        self.request(listing, extra={"Cookie": "unrelated=1"}, expected=400)
        self.request(listing, extra={"Range": "bytes=0-0"}, expected=400)
        self.request(listing, extra={"Origin": "https://localhost:5174"}, expected=400)
        entries = self.request(listing)["entries"]
        if ({"name": "Notes", "kind": "directory"} not in entries
                or {"name": "welcome.txt", "kind": "file", "bytes": "4"} not in entries):
            raise RuntimeError("file metadata did not match temporary target")
        self.wait_for(api, listing, "succeeded", 0)
        self.request(listing, expected=403)
        print("SFTP listing, one-time grant, cookie, origin and range exclusions verified", flush=True)

        self.denied_or_interrupted(api, ids)
        upload_bytes = self.competing_creates(api, ids)
        download_bytes = 0
        for length in (0, 65537, 4 * 1024 * 1024 + 17):
            data = (bytes(range(256)) * (length // 256 + 1))[:length]
            path = f"Notes/文件 %2F {length}.bin"
            up = self.issue(api, ids, "upload", path, length)
            self.preflight(up)
            posted = self.request(up, data)
            final = self.wait_for(api, up, "succeeded", length)
            if posted != final or final["cleanup_pending"] or (self.root / path).read_bytes() != data:
                raise RuntimeError("file publication not confirmed")
            upload_bytes += length
            down = self.issue(api, ids, "download", path)
            if self.request(down) != data:
                raise RuntimeError("download did not match the original bytes")
            self.wait_for(api, down, "succeeded", length)
            download_bytes += length
            print(f"Verified {length} SFTP bytes each way", flush=True)

        conflict = self.issue(api, ids, "upload", "welcome.txt", 3)
        if self.request(conflict, b"new")["phase"] != "failed":
            raise RuntimeError("existing target must refuse publication")
        self.wait_for(api, conflict, "failed", 3)
        if (self.root / "welcome.txt").read_bytes() != b"DN7\n":
            raise RuntimeError("existing file changed")
        upload_bytes += 3
        upload_bytes += self.paused_upload(api, ids, "parallel.dat", terminal)
        upload_bytes += self.paused_upload(api, ids, "cancelled.dat")
        if long_run:
            upload_bytes += self.check_renewal(api, ids)
        upload_bytes += self.paused_upload(api, ids, "logout.dat", logout=True)
        self.totals(upload_bytes, download_bytes)
        print("Verified terminal independence, explicit cancellation and no replacement")
