// Only run as the private child of run.py. No target, command or credential flags.
// Control and measurement are newline JSON on anonymous pipes. No frame logging.
import { X509Certificate, randomUUID } from "node:crypto";
import { createInterface } from "node:readline";
import { checkServerIdentity } from "node:tls";
import WebSocket from "ws";

const uuid =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const channels = new Map();
let settings;
let broken;
const check = (condition, code) => {
  if (!condition) throw new Fault(code);
};
class Fault extends Error {}

function init({ port, ca, leaf }) {
  check(
    !settings && Number.isInteger(port) && port > 1023 && port <= 65535,
    "endpoint",
  );
  const remote = new X509Certificate(Buffer.from(leaf, "base64"));
  const root = new X509Certificate(Buffer.from(ca, "base64"));
  check(
    root.ca &&
      !remote.ca &&
      remote.checkIP("127.0.0.1") &&
      remote.verify(root.publicKey),
    "fixture",
  );
  settings = {
    url: "wss://127.0.0.1:" + port + "/ws/v1/terminal",
    options: {
      agent: false,
      origin: "https://localhost:5173",
      handshakeTimeout: 5000,
      followRedirects: false,
      perMessageDeflate: false,
      maxPayload: 65536,
      minVersion: "TLSv1.3",
      rejectUnauthorized: true,
      ca: root.toString(),
      checkServerIdentity(host, cert) {
        return (
          checkServerIdentity("127.0.0.1", cert) ??
          (remote.raw.equals(cert.raw) ? undefined : new Error("leaf"))
        );
      },
    },
  };
}

class Terminal {
  bytes = 0;
  sent = 0;
  phase = "connecting";
  text = "";
  pending;
  constructor({ session_id, relay_url, ticket, expires_at }) {
    check(
      settings &&
        relay_url === settings.url &&
        uuid.test(session_id) &&
        typeof ticket === "string" &&
        ticket.length > 0 &&
        Date.parse(expires_at) > Date.now(),
      "assignment",
    );
    check(channels.size < 32 && !channels.has(session_id), "capacity");
    channels.set(session_id, this);
    this.id = session_id;
    this.request = randomUUID();
    this.socket = new WebSocket(settings.url, settings.options);
    this.socket.once("open", () => {
      this.phase = "attaching";
      this.send({
        v: 1,
        type: "session.attach",
        request_id: this.request,
        payload: { session_id, ticket },
      });
    });
    this.socket.on("error", () => this.fail("socket"));
    this.socket.on("message", (data, binary) => {
      try {
        if (binary) this.output(data);
        else this.control(JSON.parse(data.toString("utf8")));
      } catch (e) {
        this.fail(e instanceof Fault ? e.message : "frame");
      }
    });
    this.socket.on("close", (code, reason) => {
      if (this.phase !== "revoked" || code !== 1000 || reason.length !== 0) {
        this.fail("unexpected_close");
        return;
      }
      this.phase = "closed";
      this.pending?.resolve();
      this.pending = undefined;
    });
  }

  fail(code) {
    broken ??= new Fault(code);
    this.pending?.reject(broken);
  }

  wait() {
    check(!this.pending, "overlap");
    if (broken) throw broken;
    return new Promise((resolve, reject) => {
      this.pending = { resolve, reject };
    });
  }

  send(msg) {
    this.socket.send(JSON.stringify(msg), (err) => {
      if (err) this.fail("write");
    });
  }

  control({ v, type, request_id, payload }) {
    check(v === 1 && payload, "envelope");
    if (this.phase === "attaching") {
      check(
        type === "session.ready" &&
          request_id === this.request &&
          payload.session_id === this.id &&
          payload.cols === 137 &&
          payload.rows === 43 &&
          payload.output_window_bytes === 262144,
        "ready",
      );
      this.phase = "prompt";
      return;
    }
    check(
      this.phase === "revoking" &&
        type === "session.closed" &&
        payload.reason === "revoked" &&
        payload.exit_code === undefined,
      "revocation",
    );
    this.phase = "revoked";
  }

  output(data) {
    check(
      this.phase === "prompt" || this.phase === "echo",
      "unexpected_output",
    );
    check(
      data.length > 0 && this.text.length + data.length <= 8192,
      "output_size",
    );
    this.bytes += data.length;
    this.text += data.toString("latin1");
    this.send({
      v: 1,
      type: "terminal.ack",
      payload: { consumed_bytes: String(this.bytes) },
    });
    if (!this.text.endsWith("dn7$ ")) return;
    const expected =
      this.phase === "prompt"
        ? "DN7 test PTY\n43 137\ndn7$ "
        : "help\nstty size | unicode | wait | output | exit\ndn7$ ";
    check(this.text.replaceAll("\r\n", "\n") === expected, "output_content");
    this.phase = "idle";
    this.text = "";
    this.pending.resolve(performance.now());
    this.pending = undefined;
  }

  async probe() {
    check(this.phase === "idle", "not_idle");
    this.phase = "echo";
    const response = this.wait();
    const input = Buffer.from("help\r");
    this.sent += input.length;
    const start = performance.now();
    this.socket.send(input, (err) => {
      if (err) this.fail("write");
    });
    return (await response) - start;
  }
}

async function dispatch(command) {
  if (broken) throw broken;
  switch (command.op) {
    case "init":
      init(command);
      return {};
    case "open":
      await new Terminal(command.grant).wait();
      return {};
    case "probe":
      check(channels.size > 0, "empty");
      return {
        ms: await Promise.all([...channels.values()].map((s) => s.probe())),
      };
    case "arm": {
      const s = channels.get(command.id);
      check(s?.phase === "idle", "not_idle");
      s.phase = "revoking";
      return {};
    }
    case "closed": {
      const s = channels.get(command.id);
      check(s, "unknown");
      if (s.phase !== "closed") await s.wait();
      check(s.phase === "closed", "still_open");
      channels.delete(command.id);
      return { upload: s.sent, download: s.bytes };
    }
    case "done":
      check(!channels.size, "leaked");
      return {};
    default:
      throw new Fault("operation");
  }
}

async function run() {
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    check(line.length <= 32768, "oversized");
    const op = JSON.parse(line);
    const reply = await dispatch(op);
    process.stdout.write(JSON.stringify(reply) + "\n");
    if (op.op === "done") return;
  }
  throw new Fault("pipe_closed");
}

try {
  await run();
} catch (e) {
  process.stdout.write(
    JSON.stringify({ failure: e instanceof Fault ? e.message : "internal" }) +
      "\n",
  );
  process.exitCode = 1;
} finally {
  for (const s of channels.values()) s.socket.terminate();
  process.stdin.destroy();
}
