import assert from "node:assert/strict";
import crypto from "node:crypto";
import net from "node:net";
import test from "node:test";
import { createRelayServer, isDisallowedHost } from "../server.mjs";

const TOKEN = "test-container-relay-secret-12345";

function sendRawUpgrade(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const wsKey = crypto.randomBytes(16).toString("base64");
    const sock = net.connect({ host: "127.0.0.1", port }, () => {
      const lines = [
        `GET ${path} HTTP/1.1`,
        `Host: 127.0.0.1:${port}`,
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Key: ${wsKey}`,
        "Sec-WebSocket-Version: 13",
      ];
      for (const [k, v] of Object.entries(headers)) {
        lines.push(`${k}: ${v}`);
      }
      sock.write(lines.join("\r\n") + "\r\n\r\n");
    });
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx >= 0) {
        sock.off("data", onData);
        const head = buf.subarray(0, idx).toString("utf8");
        const rest = buf.subarray(idx + 4);
        resolve({ head, rest, sock });
      }
    };
    sock.on("data", onData);
    sock.once("error", reject);
  });
}

function encodeMaskedBinaryFrame(payload) {
  const mask = crypto.randomBytes(4);
  const hdr = Buffer.allocUnsafe(2 + 4);
  hdr[0] = 0x82; // FIN + binary
  hdr[1] = 0x80 | payload.length;
  mask.copy(hdr, 2);
  const out = Buffer.from(payload);
  for (let i = 0; i < out.length; i += 1) out[i] ^= mask[i & 3];
  return Buffer.concat([hdr, out]);
}

test("isDisallowedHost blocks private, loopback, metadata, and octal IPs", () => {
  assert.equal(isDisallowedHost("127.0.0.1", false), true);
  assert.equal(isDisallowedHost("127.0.0.1", true), false);
  assert.equal(isDisallowedHost("10.0.0.1"), true);
  assert.equal(isDisallowedHost("169.254.169.254"), true);
  assert.equal(isDisallowedHost("192.168.1.1"), true);
  assert.equal(isDisallowedHost("0177.0.0.1"), true);
  assert.equal(isDisallowedHost("localhost"), true);
  assert.equal(isDisallowedHost("::1", false), true);
  assert.equal(isDisallowedHost("fc00::1"), true);
  assert.equal(isDisallowedHost("1.1.1.1"), false);
  assert.equal(isDisallowedHost("example.com"), false);
});

test("container relay enforces neutral 404 auth, SSRF guard, and live WSS echo", async (t) => {
  const echoSockets = new Set();
  const echoSrv = net.createServer((s) => {
    echoSockets.add(s);
    s.on("close", () => echoSockets.delete(s));
    s.pipe(s);
  });
  await new Promise((r) => echoSrv.listen(0, "127.0.0.1", r));
  const echoPort = echoSrv.address().port;

  const srv = createRelayServer({
    relayToken: TOKEN,
    allowedPorts: `80,443,${echoPort}`,
    allowLoopback: true,
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const relayPort = srv.address().port;

  t.after(() => {
    for (const s of echoSockets) s.destroy();
    srv.closeAllConnections?.();
    srv.close();
    echoSrv.close();
  });

  // Unauthenticated probes get neutral 404 with zero service banners.
  for (const p of ["/", "/health", "/capabilities"]) {
    const r = await fetch(`http://127.0.0.1:${relayPort}${p}`);
    assert.equal(r.status, 404, `expected 404 on ${p}`);
    const body = await r.text();
    assert.equal(body, "Not Found");
    assert.equal(body.includes("bootfi"), false);
  }

  // Authenticated /capabilities works cleanly.
  const capRes = await fetch(`http://127.0.0.1:${relayPort}/capabilities`, {
    headers: { Authorization: `Bearer ${TOKEN}` },
  });
  assert.equal(capRes.status, 200);
  const caps = await capRes.json();
  assert.equal(caps.ok, true);
  assert.equal(caps.capabilities.wss_relay, true);

  // Unauthenticated WS upgrade returns 404.
  const unauthWs = await sendRawUpgrade(relayPort, `/tunnel?dst=127.0.0.1&port=${echoPort}`);
  assert.match(unauthWs.head, /^HTTP\/1\.1 404 /);
  unauthWs.sock.destroy();

  // Forbidden port returns 403.
  const badPortWs = await sendRawUpgrade(relayPort, "/tunnel?dst=example.com&port=25", {
    Authorization: `Bearer ${TOKEN}`,
  });
  assert.match(badPortWs.head, /^HTTP\/1\.1 403 /);
  badPortWs.sock.destroy();

  // Forbidden private host returns 403.
  const badHostWs = await sendRawUpgrade(relayPort, `/tunnel?dst=169.254.169.254&port=${echoPort}`, {
    Authorization: `Bearer ${TOKEN}`,
  });
  assert.match(badHostWs.head, /^HTTP\/1\.1 403 /);
  badHostWs.sock.destroy();

  // Authenticated live binary WebSocket-to-TCP echo roundtrip succeeds.
  const okWs = await sendRawUpgrade(relayPort, `/tunnel?dst=127.0.0.1&port=${echoPort}`, {
    Authorization: `Bearer ${TOKEN}`,
  });
  assert.match(okWs.head, /^HTTP\/1\.1 101 /);
  const msg = Buffer.from("hello-relay");
  okWs.sock.write(encodeMaskedBinaryFrame(msg));
  const echoed = await new Promise((resolve, reject) => {
    const chunks = okWs.rest.length ? [okWs.rest] : [];
    const check = () => {
      const joined = Buffer.concat(chunks);
      if (joined.length >= 2 + msg.length) {
        assert.equal(joined[0], 0x82);
        assert.equal(joined[1], msg.length);
        resolve(joined.subarray(2, 2 + msg.length));
        return true;
      }
      return false;
    };
    if (check()) return;
    okWs.sock.on("data", (c) => {
      chunks.push(c);
      check();
    });
    okWs.sock.once("error", reject);
  });
  assert.equal(echoed.toString("utf8"), "hello-relay");
  okWs.sock.destroy();
});
