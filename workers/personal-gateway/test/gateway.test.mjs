import test from "node:test";
import assert from "node:assert/strict";
import worker, { GatewaySessionDO } from "../src/index.js";
import { deriveSubToken, deriveVlessUuidBytes, uuidBytesToString } from "../src/auth.js";
import { isPrivateOrDisallowedHost } from "../src/net_guard.js";
import { encodeBxd1Frame, decodeBxd1Frame } from "../src/session_do.js";
import { parseVlessRequestHeader } from "../src/relay_vless.js";

function createMockSqlStorage() {
  const tables = {
    xdrive_slots: [],
    coverage_totals: [],
    seen_asns: new Set(),
    seen_pairs: new Set(),
    asn_strategy_stats: new Map(),
  };
  const emptyRes = () => ({ toArray: () => [] });
  return {
    tables,
    sql: {
      exec(query, ...params) {
        const q = query.replace(/\s+/g, " ").trim();
        if (q.startsWith("CREATE TABLE")) return emptyRes();
        if (q.startsWith("INSERT OR IGNORE INTO coverage_totals")) {
          if (tables.coverage_totals.length === 0) {
            tables.coverage_totals.push({
              id: 1,
              events_v2: 0,
              exploration_events: 0,
              inconclusive_events: 0,
              updated_at: null,
            });
          }
          return emptyRes();
        }
        if (q.startsWith("UPDATE coverage_totals")) {
          const row = tables.coverage_totals[0];
          row.events_v2 += Number(params[0]);
          row.exploration_events += Number(params[1]);
          row.inconclusive_events += Number(params[2]);
          row.updated_at = params[3];
          return emptyRes();
        }
        if (q.startsWith("SELECT events_v2, exploration_events")) {
          return { toArray: () => [...tables.coverage_totals] };
        }
        if (q.startsWith("SELECT COUNT(*) AS cnt FROM seen_asns")) {
          return { toArray: () => [{ cnt: tables.seen_asns.size }] };
        }
        if (q.startsWith("INSERT OR IGNORE INTO seen_asns")) {
          tables.seen_asns.add(params[0]);
          return emptyRes();
        }
        if (q.startsWith("SELECT COUNT(*) AS cnt FROM seen_pairs")) {
          return { toArray: () => [{ cnt: tables.seen_pairs.size }] };
        }
        if (q.startsWith("INSERT OR IGNORE INTO seen_pairs")) {
          tables.seen_pairs.add(params[0]);
          return emptyRes();
        }
        if (q.startsWith("SELECT COUNT(*) AS cnt FROM asn_strategy_stats")) {
          return { toArray: () => [{ cnt: tables.asn_strategy_stats.size }] };
        }
        if (q.startsWith("INSERT INTO asn_strategy_stats")) {
          const [asn, svc, tr, ir, legacy, okAdd, failAdd, rttSum, rttCnt, updated] = params;
          const key = `${asn}|${svc}|${tr}|${ir}`;
          const prev = tables.asn_strategy_stats.get(key);
          if (prev) {
            prev.ok_count += okAdd;
            prev.fail_count += failAdd;
            prev.rtt_sum_ms += rttSum;
            prev.rtt_count += rttCnt;
            prev.legacy_name = legacy ?? prev.legacy_name;
            prev.updated_at = updated;
          } else {
            tables.asn_strategy_stats.set(key, {
              asn,
              service_class: svc,
              transport: tr,
              strategy_ir: ir,
              legacy_name: legacy,
              ok_count: okAdd,
              fail_count: failAdd,
              rtt_sum_ms: rttSum,
              rtt_count: rttCnt,
              updated_at: updated,
            });
          }
          return emptyRes();
        }
        if (q.includes("FROM asn_strategy_stats WHERE asn = ? AND transport = ?")) {
          const [asn, tr] = params;
          return {
            toArray: () =>
              [...tables.asn_strategy_stats.values()].filter(
                (r) => r.asn === asn && r.transport === tr,
              ),
          };
        }
        if (q.includes("FROM asn_strategy_stats WHERE asn = ?")) {
          const [asn] = params;
          return {
            toArray: () =>
              [...tables.asn_strategy_stats.values()].filter((r) => r.asn === asn),
          };
        }
        if (q.startsWith("INSERT OR REPLACE INTO xdrive_slots")) {
          const [seq, slot, fin, frame] = params;
          const idx = tables.xdrive_slots.findIndex((r) => r.seq === seq);
          const rec = { seq, slot, fin, frame };
          if (idx >= 0) tables.xdrive_slots[idx] = rec;
          else tables.xdrive_slots.push(rec);
          tables.xdrive_slots.sort((a, b) => a.seq - b.seq);
          return emptyRes();
        }
        if (q.startsWith("SELECT seq, frame FROM xdrive_slots")) {
          return { toArray: () => tables.xdrive_slots.slice(0, 1) };
        }
        if (q.startsWith("SELECT seq FROM xdrive_slots")) {
          return { toArray: () => tables.xdrive_slots.slice(0, 1).map((r) => ({ seq: r.seq })) };
        }
        if (q.startsWith("DELETE FROM xdrive_slots WHERE seq = ?")) {
          tables.xdrive_slots = tables.xdrive_slots.filter((r) => r.seq !== params[0]);
          return emptyRes();
        }
        if (q.startsWith("DELETE FROM xdrive_slots;")) {
          tables.xdrive_slots = [];
          return emptyRes();
        }
        return emptyRes();
      },
    },
    async setAlarm() {},
  };
}

function createDoNamespace(envRef) {
  const instances = new Map();
  return {
    idFromName(name) {
      return name;
    },
    get(id) {
      if (!instances.has(id)) {
        const storage = createMockSqlStorage();
        const state = {
          storage,
          blockConcurrencyWhile(fn) {
            return fn();
          },
        };
        instances.set(id, new GatewaySessionDO(state, envRef));
      }
      return instances.get(id);
    },
  };
}

function createMockWebSocketPair() {
  const listeners = { message: [], close: [] };
  const sent = [];
  const server = {
    accept() {},
    addEventListener(type, fn) {
      listeners[type]?.push(fn);
    },
    send(data) {
      sent.push(data instanceof Uint8Array ? new Uint8Array(data) : data);
    },
    close(code, reason) {
      server.closed = { code, reason };
    },
    closed: null,
    _emitMessage(data) {
      for (const fn of listeners.message) fn({ data });
    },
    _emitClose() {
      for (const fn of listeners.close) fn({});
    },
    _sent: sent,
  };
  const client = { _server: server, _sent: sent };
  return [client, server];
}

function createMockTcpSocket(replyBytes) {
  const written = [];
  const readable = new ReadableStream({
    start(controller) {
      if (replyBytes && replyBytes.byteLength > 0) {
        controller.enqueue(replyBytes);
      }
      controller.close();
    },
  });
  const writable = new WritableStream({
    write(chunk) {
      written.push(chunk instanceof Uint8Array ? new Uint8Array(chunk) : new Uint8Array(chunk));
    },
  });
  return { opened: Promise.resolve(), readable, writable, _written: written };
}

function createMockBucketAndKv() {
  const r2Map = new Map();
  const kvMap = new Map();
  return {
    bucket: {
      async put(k, v) {
        r2Map.set(k, v);
      },
      async get(k) {
        if (!r2Map.has(k)) return null;
        const val = r2Map.get(k);
        return {
          async text() {
            return typeof val === "string" ? val : new TextDecoder().decode(val);
          },
          body: null,
        };
      },
      async delete(k) {
        r2Map.delete(k);
      },
    },
    kv: {
      async put(k, v) {
        kvMap.set(k, v);
      },
      async get(k) {
        return kvMap.get(k) ?? null;
      },
      async delete(k) {
        kvMap.delete(k);
      },
    },
  };
}

function buildDnsQueryPacket(domain) {
  const labels = domain.split(".");
  const qLen = labels.reduce((s, l) => s + 1 + l.length, 0) + 1;
  const pkt = new Uint8Array(12 + qLen + 4);
  pkt[0] = 0x12;
  pkt[1] = 0x34;
  pkt[2] = 0x01; // RD=1
  pkt[5] = 0x01; // QDCOUNT=1
  let off = 12;
  for (const l of labels) {
    pkt[off++] = l.length;
    for (let i = 0; i < l.length; i += 1) pkt[off++] = l.charCodeAt(i);
  }
  pkt[off++] = 0;
  pkt[off++] = 0;
  pkt[off++] = 1; // A
  pkt[off++] = 0;
  pkt[off++] = 1; // IN
  return pkt;
}

const TOKEN = "bootfi-test-token-123456";

test("derived sub-token & VLESS UUID deterministic contract", async () => {
  const dohSub = await deriveSubToken(TOKEN, "bootfi-doh-v1", 24);
  const tgSub = await deriveSubToken(TOKEN, "bootfi-tg-v1", 24);
  const uuidStr = uuidBytesToString(await deriveVlessUuidBytes(TOKEN));

  assert.equal(dohSub.length, 24);
  assert.equal(tgSub.length, 24);
  assert.notEqual(dohSub, tgSub);
  assert.match(uuidStr, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(dohSub, await deriveSubToken(TOKEN, "bootfi-doh-v1", 24));
  assert.equal(tgSub, await deriveSubToken(TOKEN, "bootfi-tg-v1", 24));
  assert.equal(uuidStr, uuidBytesToString(await deriveVlessUuidBytes(TOKEN)));
  // Exact cross-platform test vectors verified in Kotlin PersonalWorkerTests.kt:
  assert.equal(dohSub, "dbf12c880ef713be986c7969");
  assert.equal(tgSub, "9b06cf6b073004dbc17b7dac");
  assert.equal(uuidStr, "0fc44b9f-4662-4eeb-a80a-45bf96873f3f");
});

test("/health and /capabilities report live bindings and enforce auth", async () => {
  const { bucket, kv } = createMockBucketAndKv();
  const env = {
    RELAY_TOKEN: TOKEN,
    GATEWAY_BUCKET: bucket,
    GATEWAY_KV: kv,
    CF_TURN_TOKEN_ID: "tid",
    CF_TURN_API_TOKEN: "tkey",
  };
  env.SESSION_DO = createDoNamespace(env);

  const health = await worker.fetch(new Request("https://gw.example/health"), env);
  assert.equal(health.status, 200);
  const hJson = await health.json();
  assert.equal(hJson.ok, true);
  assert.equal(hJson.do_bound, true);
  assert.equal(hJson.r2_bound, true);
  assert.equal(hJson.kv_bound, true);
  assert.equal(hJson.turn_configured, true);

  const unauth = await worker.fetch(new Request("https://gw.example/capabilities"), env);
  assert.equal(unauth.status, 401);

  const capReq = new Request("https://gw.example/capabilities", {
    headers: { Authorization: `Bearer ${TOKEN}` },
  });
  capReq.cf = { asn: 12345, country: "RU", colo: "DME" };
  const capRes = await worker.fetch(capReq, env);
  assert.equal(capRes.status, 200);
  const cap = await capRes.json();
  assert.equal(cap.capabilities.xhttp_packet_up, true);
  assert.equal(cap.capabilities.xdrive_bxd1, true);
  assert.equal(cap.capabilities.turn_credentials, true);
  assert.equal(cap.capabilities.profile_sync, true);
  assert.equal(cap.edge.asn, 12345);
  assert.equal(cap.edge.colo, "DME");
});

test("SSRF and port 25 guard rejects private, loopback, mapped IPv6, and non-canonical hosts", () => {
  for (const bad of [
    "",
    "localhost",
    "foo.local",
    "127.0.0.1",
    "10.0.0.1",
    "100.64.0.1",
    "172.16.5.4",
    "192.168.1.1",
    "169.254.169.254",
    "0177.0.0.1",
    "0x7f000001",
    "2130706433",
    "::1",
    "::",
    "fc00::1",
    "fd12::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.2",
    "64:ff9b::127.0.0.1",
  ]) {
    assert.equal(isPrivateOrDisallowedHost(bad), true, `expected blocked: ${bad}`);
  }
  assert.equal(isPrivateOrDisallowedHost("example.com"), false);
  assert.equal(isPrivateOrDisallowedHost("93.184.216.34"), false);
  assert.equal(isPrivateOrDisallowedHost("2606:4700:4700::1111"), false);
});

test("/apiws Telegram allowlist and derived sub-token path", async () => {
  const tgSub = await deriveSubToken(TOKEN, "bootfi-tg-v1", 24);
  let forwardedUrl = null;
  const env = {
    RELAY_TOKEN: TOKEN,
    TG_REQUIRE_SECRET: "true",
    __fetch: async (u) => {
      forwardedUrl = u;
      return new Response("ws-ok", { status: 200 });
    },
  };

  const missingSecret = await worker.fetch(
    new Request("https://gw.example/apiws?dst=kws2.web.telegram.org", {
      headers: { Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(missingSecret.status, 401);

  const badHost = await worker.fetch(
    new Request(`https://gw.example/apiws/${tgSub}?dst=evil.example.com`, {
      headers: { Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(badHost.status, 403);

  const ok = await worker.fetch(
    new Request(`https://gw.example/apiws/${tgSub}?dst=kws4.web.telegram.org`, {
      headers: { Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(ok.status, 200);
  assert.equal(forwardedUrl, "https://kws4.web.telegram.org/apiws");
});

test("/tunnel supports dst, host, X-Target-Host, and falls back to proxyip when CF IP blocked", async () => {
  const dialed = [];
  const wsRes = { pair: null };
  const env = {
    RELAY_TOKEN: TOKEN,
    DEFAULT_PROXYIP: "198.51.100.42:443",
    __createWebSocketPair: () => {
      const p = createMockWebSocketPair();
      wsRes.pair = p;
      return p;
    },
    __wsResponse: (client) => ({ status: 101, webSocket: client }),
    __connect: ({ hostname, port }) => {
      dialed.push(`${hostname}:${port}`);
      if (hostname === "api.openai.com") {
        throw new Error("proxy request failed, cannot connect to the specified address");
      }
      return createMockTcpSocket(new Uint8Array([0x4f, 0x4b]));
    },
  };

  // Port 25 rejected
  const port25 = await worker.fetch(
    new Request("https://gw.example/tunnel?dst=example.com&port=25", {
      headers: { Authorization: `Bearer ${TOKEN}`, Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(port25.status, 403);

  // ?dst= with proxyip fallback
  const ok = await worker.fetch(
    new Request("https://gw.example/tunnel?dst=api.openai.com&port=443", {
      headers: { Authorization: `Bearer ${TOKEN}`, Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(Boolean(ok.webSocket || ok.status === 101 || ok.status === 200), true);
  // Wait a tick for pipe reader
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(dialed, ["api.openai.com:443", "198.51.100.42:443"]);
  assert.deepEqual(Array.from(wsRes.pair[1]._sent[0]), [0x4f, 0x4b]);
});

test("/vless parses v0 header, rejects bad UUID, proxies TCP, and answers UDP-53 via DoH", async () => {
  const uuidBytes = await deriveVlessUuidBytes(TOKEN);
  const badUuid = new Uint8Array(uuidBytes);
  badUuid[0] ^= 0xff;

  // Header parse sanity
  const domain = "example.com";
  const tcpHdr = new Uint8Array(1 + 16 + 1 + 1 + 2 + 1 + 1 + domain.length + 2);
  tcpHdr[0] = 0;
  tcpHdr.set(uuidBytes, 1);
  tcpHdr[17] = 0; // addons len
  tcpHdr[18] = 1; // TCP
  tcpHdr[19] = 0x01;
  tcpHdr[20] = 0xbb; // 443
  tcpHdr[21] = 2; // Domain
  tcpHdr[22] = domain.length;
  for (let i = 0; i < domain.length; i += 1) tcpHdr[23 + i] = domain.charCodeAt(i);
  tcpHdr[23 + domain.length] = 0xaa;
  tcpHdr[24 + domain.length] = 0xbb;

  const parsed = parseVlessRequestHeader(tcpHdr);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.host, "example.com");
  assert.equal(parsed.port, 443);
  assert.deepEqual(Array.from(parsed.payload), [0xaa, 0xbb]);

  const dialed = [];
  let activePair = null;
  const env = {
    RELAY_TOKEN: TOKEN,
    __createWebSocketPair: () => {
      activePair = createMockWebSocketPair();
      return activePair;
    },
    __wsResponse: (client) => ({ status: 101, webSocket: client }),
    __connect: ({ hostname, port }) => {
      dialed.push(`${hostname}:${port}`);
      return createMockTcpSocket(new Uint8Array([0x01, 0x02]));
    },
    __fetch: async () =>
      new Response(new Uint8Array([0xde, 0xad, 0xbe, 0xef]), {
        status: 200,
        headers: { "content-type": "application/dns-message" },
      }),
  };

  // Bad UUID closes with 1008
  await worker.fetch(
    new Request("https://gw.example/vless", { headers: { Upgrade: "websocket" } }),
    env,
  );
  const badHdr = new Uint8Array(tcpHdr);
  badHdr.set(badUuid, 1);
  activePair[1]._emitMessage(badHdr.buffer);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(activePair[1].closed?.code, 1008);

  // Valid TCP
  await worker.fetch(
    new Request("https://gw.example/vless", { headers: { Upgrade: "websocket" } }),
    env,
  );
  activePair[1]._emitMessage(tcpHdr.buffer);
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(dialed, ["example.com:443"]);
  assert.deepEqual(Array.from(activePair[1]._sent[0]), [0x00, 0x00]);
  assert.deepEqual(Array.from(activePair[1]._sent[1]), [0x01, 0x02]);

  // Valid UDP/53 DoH
  await worker.fetch(
    new Request("https://gw.example/vless", { headers: { Upgrade: "websocket" } }),
    env,
  );
  const dnsQ = buildDnsQueryPacket("example.com");
  const udpHdr = new Uint8Array(1 + 16 + 1 + 1 + 2 + 1 + 4 + 2 + dnsQ.byteLength);
  udpHdr[0] = 0;
  udpHdr.set(uuidBytes, 1);
  udpHdr[17] = 0;
  udpHdr[18] = 2; // UDP
  udpHdr[19] = 0;
  udpHdr[20] = 53; // port 53
  udpHdr[21] = 1; // IPv4
  udpHdr.set([1, 1, 1, 1], 22);
  udpHdr[26] = (dnsQ.byteLength >> 8) & 0xff;
  udpHdr[27] = dnsQ.byteLength & 0xff;
  udpHdr.set(dnsQ, 28);
  activePair[1]._emitMessage(udpHdr.buffer);
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(Array.from(activePair[1]._sent[0]), [0x00, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
});

test("/xhttp stateless H2 stream-one and stateful DO packet-up", async () => {
  const env = {
    RELAY_TOKEN: TOKEN,
    MIGRATE_URL: "https://backup.example.com/xhttp",
    __connect: () => createMockTcpSocket(new TextEncoder().encode("pong")),
  };
  env.SESSION_DO = createDoNamespace(env);

  // H2 stream-one (POST without seq)
  const h2Res = await worker.fetch(
    new Request("https://gw.example/xhttp?dst=example.com&port=443&sid=h2sid", {
      method: "POST",
      headers: { Authorization: `Bearer ${TOKEN}` },
      body: "ping",
    }),
    env,
  );
  assert.equal(h2Res.status, 200);
  assert.equal(h2Res.headers.get("X-Bootfi-Migrate-Url"), "https://backup.example.com/xhttp");
  assert.equal(await h2Res.text(), "pong");

  // H1.1 packet-up via DO
  const getRes = await worker.fetch(
    new Request("https://gw.example/xhttp?dst=example.com&port=443&sid=s1", {
      method: "GET",
      headers: { Authorization: `Bearer ${TOKEN}` },
    }),
    env,
  );
  assert.equal(getRes.status, 200);
  assert.equal(await getRes.text(), "pong");

  const postRes = await worker.fetch(
    new Request("https://gw.example/xhttp?dst=example.com&port=443&sid=s1&seq=1&close=1", {
      method: "POST",
      headers: { Authorization: `Bearer ${TOKEN}` },
      body: "hello",
    }),
    env,
  );
  assert.equal(postRes.status, 204);
});

test("/xdrive BXD1 round-trip via GatewaySessionDO", async () => {
  const env = {
    RELAY_TOKEN: TOKEN,
    __connect: () => createMockTcpSocket(new TextEncoder().encode("reply-data")),
  };
  env.SESSION_DO = createDoNamespace(env);

  const frame = encodeBxd1Frame(1, false, new TextEncoder().encode("hi"));
  const putRes = await worker.fetch(
    new Request("https://gw.example/xdrive/up/xdsid/0", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "X-Session-Id": "xdsid",
        "X-Target": "example.com:443",
      },
      body: frame,
    }),
    env,
  );
  assert.equal(putRes.status, 204);
  await new Promise((r) => setTimeout(r, 15));

  const getRes = await worker.fetch(
    new Request("https://gw.example/xdrive/dn/xdsid/0", {
      method: "GET",
      headers: { Authorization: `Bearer ${TOKEN}`, "X-Session-Id": "xdsid" },
    }),
    env,
  );
  assert.equal(getRes.status, 200);
  const decoded = decodeBxd1Frame(new Uint8Array(await getRes.arrayBuffer()));
  assert.equal(decoded.ok, true);
  assert.equal(decoded.seq, 1);
  assert.equal(new TextDecoder().decode(decoded.payload), "reply-data");

  const delRes = await worker.fetch(
    new Request("https://gw.example/xdrive/dn/xdsid/0", {
      method: "DELETE",
      headers: { Authorization: `Bearer ${TOKEN}`, "X-Session-Id": "xdsid" },
    }),
    env,
  );
  assert.equal(delRes.status, 204);
});

test("/dns-query derived secret auth, blocklist NXDOMAIN, and upstream forwarding", async () => {
  const dohSub = await deriveSubToken(TOKEN, "bootfi-doh-v1", 24);
  const env = {
    RELAY_TOKEN: TOKEN,
    DOH_BLOCKLIST: "ads.example.com",
    __fetch: async () =>
      new Response(new Uint8Array([1, 2, 3, 4]), {
        status: 200,
        headers: { "content-type": "application/dns-message" },
      }),
  };

  // Blocked domain returns NXDOMAIN (rcode 3)
  const blockedQ = buildDnsQueryPacket("tracker.ads.example.com");
  const blockedRes = await worker.fetch(
    new Request(`https://gw.example/dns-query/${dohSub}`, {
      method: "POST",
      headers: { "content-type": "application/dns-message" },
      body: blockedQ,
    }),
    env,
  );
  assert.equal(blockedRes.status, 200);
  const blockedBytes = new Uint8Array(await blockedRes.arrayBuffer());
  assert.equal(blockedBytes[3] & 0x0f, 3);

  // Normal domain forwarded via GET base64url
  const normalQ = buildDnsQueryPacket("example.org");
  const b64 = Buffer.from(normalQ).toString("base64url");
  const okRes = await worker.fetch(
    new Request(`https://gw.example/dns-query/${dohSub}?dns=${b64}`, { method: "GET" }),
    env,
  );
  assert.equal(okRes.status, 200);
  assert.deepEqual(Array.from(new Uint8Array(await okRes.arrayBuffer())), [1, 2, 3, 4]);

  // Wrong secret rejected
  const badRes = await worker.fetch(
    new Request("https://gw.example/dns-query/wrongsecret", { method: "POST", body: normalQ }),
    env,
  );
  assert.equal(badRes.status, 401);
});

test("/diag/*, /updates/*, /turn/credentials, /sync/profile, and /v2/priors", async () => {
  const { bucket, kv } = createMockBucketAndKv();
  const env = {
    RELAY_TOKEN: TOKEN,
    GATEWAY_BUCKET: bucket,
    GATEWAY_KV: kv,
    __fetch: async (u) => {
      if (u.includes("/releases/latest")) {
        return new Response(
          JSON.stringify({
            tag_name: "v2.0.0",
            assets: [
              { name: "bootfi-v2.0.0.apk", browser_download_url: "https://github.com/x/y/bootfi.apk" },
              { name: "SHA256SUMS.txt", browser_download_url: "https://github.com/x/y/SHA256SUMS.txt" },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (u.includes("rtc.live.cloudflare.com")) {
        return new Response(
          JSON.stringify({
            iceServers: [{ username: "turn-user", credential: "turn-pass" }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("not mocked", { status: 404 });
    },
  };
  env.SESSION_DO = createDoNamespace(env);

  // /diag/meta & /diag/20kb
  const metaReq = new Request("https://gw.example/diag/meta");
  metaReq.cf = { asn: 42000, country: "RU", colo: "LED", tlsVersion: "TLSv1.3", httpProtocol: "h2" };
  const meta = await (await worker.fetch(metaReq, env)).json();
  assert.equal(meta.cf.asn, 42000);
  const p20 = await worker.fetch(new Request("https://gw.example/diag/20kb"), env);
  assert.equal((await p20.arrayBuffer()).byteLength, 20_480);

  // /updates/latest rewrites asset URLs; path traversal rejected
  const upd = await (
    await worker.fetch(
      new Request("https://gw.example/updates/latest", {
        headers: { Authorization: `Bearer ${TOKEN}` },
      }),
      env,
    )
  ).json();
  assert.equal(
    upd.assets[0].browser_download_url,
    "https://gw.example/updates/asset/v2.0.0/bootfi-v2.0.0.apk",
  );
  const trav = await worker.fetch(
    new Request("https://gw.example/updates/asset/v2.0.0/..%2Fsecret.apk", {
      headers: { Authorization: `Bearer ${TOKEN}` },
    }),
    env,
  );
  assert.equal(trav.status, 403);

  // /turn/credentials unconfigured -> 503, configured -> 200
  const turnUnconf = await worker.fetch(
    new Request("https://gw.example/turn/credentials", {
      method: "POST",
      headers: { Authorization: `Bearer ${TOKEN}` },
    }),
    env,
  );
  assert.equal(turnUnconf.status, 503);
  env.CF_TURN_TOKEN_ID = "tid";
  env.CF_TURN_API_TOKEN = "tsecret";
  const turnOk = await (
    await worker.fetch(
      new Request("https://gw.example/turn/credentials", {
        method: "POST",
        headers: { Authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({ ttl: 1800 }),
      }),
      env,
    )
  ).json();
  assert.equal(turnOk.username, "turn-user");
  assert.equal(turnOk.credential, "turn-pass");

  // /sync/profile PUT / GET / DELETE
  const envPayload = {
    schema: "bootfi.e2ee-profile-sync/v1",
    salt_b64: "AAAA",
    iv_b64: "BBBB",
    ciphertext_b64: "CCCC",
    updated_at_ms: 1700000000000,
  };
  assert.equal(
    (
      await worker.fetch(
        new Request("https://gw.example/sync/profile", {
          method: "PUT",
          headers: { Authorization: `Bearer ${TOKEN}` },
          body: JSON.stringify(envPayload),
        }),
        env,
      )
    ).status,
    200,
  );
  const pulled = await (
    await worker.fetch(
      new Request("https://gw.example/sync/profile", {
        headers: { Authorization: `Bearer ${TOKEN}` },
      }),
      env,
    )
  ).json();
  assert.equal(pulled.ciphertext_b64, "CCCC");
  assert.equal(
    (
      await worker.fetch(
        new Request("https://gw.example/sync/profile", {
          method: "DELETE",
          headers: { Authorization: `Bearer ${TOKEN}` },
        }),
        env,
      )
    ).status,
    204,
  );

  // /v2/telemetry -> /v2/priors ranking per ASN
  const telReq = new Request("https://gw.example/v2/telemetry", {
    method: "POST",
    headers: { Authorization: `Bearer ${TOKEN}`, "content-type": "application/json" },
    body: JSON.stringify({
      schema_version: 2,
      events: [
        {
          net: { transport: "cellular" },
          target: { service_class: "media" },
          action: { strategy_ir: "v1:1121140100", legacy_name: "raw_oob" },
          outcome: { ok: true, status: "ok_with_desync" },
          metrics: { fail_or_ttfb_ms: 95 },
        },
        {
          net: { transport: "cellular" },
          target: { service_class: "media" },
          action: { strategy_ir: "v1:1121140100", legacy_name: "raw_oob" },
          outcome: { ok: true, status: "ok_with_desync" },
          metrics: { fail_or_ttfb_ms: 105 },
        },
        {
          net: { transport: "cellular" },
          target: { service_class: "media" },
          action: { strategy_ir: "v1:1121100200", legacy_name: "raw_split" },
          outcome: { ok: false, status: "dpi_tls_block" },
        },
      ],
    }),
  });
  telReq.cf = { asn: 25159, country: "RU", colo: "DME" };
  assert.equal((await worker.fetch(telReq, env)).status, 202);

  const priorsReq = new Request("https://gw.example/v2/priors?transport=cellular");
  priorsReq.cf = { asn: 25159, country: "RU", colo: "DME" };
  const priorsJson = await (await worker.fetch(priorsReq, env)).json();
  assert.equal(priorsJson.priors.media[0].strategy_ir, "v1:1121140100");
  assert.equal(priorsJson.priors.media[0].legacy_name, "raw_oob");
  assert.equal(priorsJson.priors.media[0].ok_count, 2);
  assert.equal(priorsJson.priors.media[0].avg_rtt_ms, 100);
});

test("index_service.js clean bundle has zero cloudflare:sockets or proxy imports and strict neutral 404 auth", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const srcDir = path.dirname(fileURLToPath(new URL("../src/index_service.js", import.meta.url)));

  // Transitively collect all imported local modules starting from index_service.js.
  const visited = new Set();
  const queue = ["index_service.js"];
  while (queue.length > 0) {
    const cur = queue.shift();
    if (visited.has(cur)) continue;
    visited.add(cur);
    const full = path.join(srcDir, cur);
    const text = fs.readFileSync(full, "utf8");
    assert.equal(text.includes("cloudflare:sockets"), false, `${cur} must not reference cloudflare:sockets`);
    assert.equal(text.includes("relay_vless"), false, `${cur} must not reference relay_vless`);
    assert.equal(text.includes("net_guard"), false, `${cur} must not import net_guard`);
    assert.equal(text.includes('"/tunnel"'), false, `${cur} must not expose /tunnel`);
    const re = /(?:from|import)\s+["']\.\/([^"']+\.js)["']/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      queue.push(m[1]);
    }
  }
  assert.equal(visited.has("relay_vless.js"), false);
  assert.equal(visited.has("relay_wss.js"), false);
  assert.equal(visited.has("net_guard.js"), false);
  assert.equal(visited.has("session_do.js"), false);

  const cleanWorker = (await import("../src/index_service.js")).default;
  const env = {
    RELAY_TOKEN: "clean-worker-secret-token-xyz",
    __fetch: async () => new Response("ok", { status: 200 }),
  };
  const tgSub = await deriveSubToken(env.RELAY_TOKEN, "bootfi-tg-v1", 24);
  const dohSub = await deriveSubToken(env.RELAY_TOKEN, "bootfi-doh-v1", 24);

  // Unauthenticated probes must receive neutral plain-text 404 with zero service banners.
  for (const p of ["/", "/health", "/capabilities", "/diag/meta", "/diag/20kb", "/v2/priors", "/v2/coverage", "/bootstrap/latest", "/apiws", "/tunnel", "/vless"]) {
    const r = await cleanWorker.fetch(new Request(`https://edge.example${p}`), env);
    assert.equal(r.status, 404, `expected neutral 404 on unauth ${p}`);
    const body = await r.text();
    assert.equal(body, "Not Found");
    assert.equal(body.includes("bootfi"), false);
  }

  // Authenticated /capabilities reports clean profile with raw TCP relays disabled.
  const capRes = await cleanWorker.fetch(
    new Request("https://edge.example/capabilities", {
      headers: { Authorization: `Bearer ${env.RELAY_TOKEN}` },
    }),
    env,
  );
  assert.equal(capRes.status, 200);
  const caps = await capRes.json();
  assert.equal(caps.profile, "cf_service_clean");
  assert.equal(caps.capabilities.wss_relay, false);
  assert.equal(caps.capabilities.vless_ws, false);
  assert.equal(caps.capabilities.telegram_ws, true);
  assert.equal(caps.capabilities.private_doh, true);

  // Authenticated /diag/20kb returns exact 20,480 bytes.
  const diagRes = await cleanWorker.fetch(
    new Request("https://edge.example/diag/20kb", {
      headers: { Authorization: `Bearer ${env.RELAY_TOKEN}` },
    }),
    env,
  );
  assert.equal(diagRes.status, 200);
  assert.equal((await diagRes.arrayBuffer()).byteLength, 20_480);

  // Sub-token /apiws rejects missing secret with 404, accepts valid derived secret.
  const tgNoSec = await cleanWorker.fetch(
    new Request("https://edge.example/apiws?dst=kws2.web.telegram.org", {
      headers: { Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(tgNoSec.status, 404);
  const tgOk = await cleanWorker.fetch(
    new Request(`https://edge.example/apiws/${tgSub}?dst=kws2.web.telegram.org`, {
      headers: { Upgrade: "websocket" },
    }),
    env,
  );
  assert.equal(tgOk.status, 200);

  // Sub-token DoH rejects wrong secret with 404 and routes valid secret cleanly.
  const badDoh = await cleanWorker.fetch(
    new Request("https://edge.example/dns-query/wrongsecret", {
      method: "POST",
      body: new Uint8Array(12),
    }),
    env,
  );
  assert.equal(badDoh.status, 404);
  const dnsQuery = new Uint8Array(12);
  dnsQuery[0] = 0x12;
  dnsQuery[1] = 0x34;
  const goodDoh = await cleanWorker.fetch(
    new Request(`https://edge.example/dns-query/${dohSub}`, {
      method: "POST",
      body: dnsQuery,
    }),
    env,
  );
  assert.equal(goodDoh.status, 200);
});

test("index.js with STRICT_AUTH=true hides /health and /diag/* behind neutral 404", async () => {
  const env = {
    RELAY_TOKEN: "strict-legacy-secret-123",
    STRICT_AUTH: "true",
    TG_REQUIRE_SECRET: "true",
  };
  for (const p of ["/health", "/diag/meta", "/diag/20kb", "/v2/priors", "/proxy-pool", "/bootstrap/latest"]) {
    const r = await worker.fetch(new Request(`https://edge.example${p}`), env);
    assert.equal(r.status, 404, `expected 404 on ${p} with STRICT_AUTH`);
  }
  const okHealth = await worker.fetch(
    new Request("https://edge.example/health", {
      headers: { Authorization: `Bearer ${env.RELAY_TOKEN}` },
    }),
    env,
  );
  assert.equal(okHealth.status, 200);
});
