// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { describe, it } from "node:test";
import { loadConfig } from "../src/config.mjs";
import { createProxyServer } from "../src/server.mjs";

function listen(server, host = "127.0.0.1", port = 0) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        url: `http://${host}:${addr.port}`,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

async function startMockLocalBackend(handler) {
  const srv = createServer(async (req, res) => {
    const raw = await readBody(req);
    const json = raw ? JSON.parse(raw) : null;
    await handler(req, res, json);
  });
  return listen(srv);
}

async function startMockHangyan(handler) {
  const srv = createServer(async (req, res) => {
    const raw = await readBody(req);
    const json = raw ? JSON.parse(raw) : null;
    await handler(req, res, json);
  });
  return listen(srv);
}

describe("config & loopback guards", () => {
  it("defaults to 127.0.0.1:18540 in local mode", () => {
    const cfg = loadConfig({});
    assert.equal(cfg.host, "127.0.0.1");
    assert.equal(cfg.port, 18540);
    assert.equal(cfg.mode, "local");
    assert.equal(cfg.local.baseUrl, "http://127.0.0.1:18530");
    assert.equal(cfg.hangyan.chatUrl, "https://ai.soho.komect.com/ai/llm/gw/v1/chat/completions");
    assert.equal(cfg.apiKeyHash, null);
  });

  it("rejects non-loopback bind hosts unless LOCAL_PROXY_ALLOW_NON_LOOPBACK=true", () => {
    for (const host of ["0.0.0.0", "::", "192.0.2.10", "example.com", "192.168.1.50"]) {
      assert.throws(() => loadConfig({ LOCAL_PROXY_HOST: host }), /Refusing to bind non-loopback/);
    }
    for (const host of ["127.0.0.1", "127.0.0.2", "::1", "[::1]", "localhost"]) {
      assert.doesNotThrow(() => loadConfig({ LOCAL_PROXY_HOST: host }));
    }
    const optedIn = loadConfig({
      LOCAL_PROXY_HOST: "0.0.0.0",
      LOCAL_PROXY_ALLOW_NON_LOOPBACK: "true",
    });
    assert.equal(optedIn.host, "0.0.0.0");
    assert.equal(optedIn.hostIsLoopback, false);
  });

  it("rejects non-loopback upstream URL unless opt-in and plain-HTTP remote Hangyan", () => {
    assert.throws(
      () => loadConfig({ LOCAL_PROXY_UPSTREAM_URL: "http://192.0.2.5:18530" }),
      /Refusing non-loopback LOCAL_PROXY_UPSTREAM_URL/,
    );
    assert.doesNotThrow(() =>
      loadConfig({
        LOCAL_PROXY_UPSTREAM_URL: "http://192.0.2.5:18530",
        LOCAL_PROXY_ALLOW_REMOTE_UPSTREAM: "true",
      }),
    );
    assert.throws(
      () => loadConfig({ HANGYAN_BASE_URL: "http://example.com/v1" }),
      /Refusing plain-HTTP non-loopback HANGYAN_BASE_URL/,
    );
    const bareOrigin = loadConfig({ HANGYAN_BASE_URL: "https://ai.soho.komect.com" });
    assert.equal(bareOrigin.hangyan.chatUrl, "https://ai.soho.komect.com/ai/llm/gw/v1/chat/completions");
  });
});

describe("health, auth, and CORS", () => {
  it("returns /health without leaking secrets and enforces Bearer auth on /v1/*", async () => {
    const logs = [];
    const cfg = loadConfig({
      LOCAL_PROXY_PORT: "0",
      LOCAL_PROXY_API_KEY: "tok_synthetic_proxy_secret",
      LOCAL_PROXY_UPSTREAM_KEY: "key_synthetic_local_secret",
      HANGYAN_API_KEY: "key_synthetic_hangyan_secret",
      LOCAL_PROXY_MODE: "auto",
    });
    const proxy = await listen(createProxyServer(cfg, { log: (e) => logs.push(JSON.stringify(e)) }));
    try {
      const healthRes = await fetch(`${proxy.url}/health`);
      assert.equal(healthRes.status, 200);
      const healthText = await healthRes.text();
      assert.equal(healthText.includes("tok_synthetic_proxy_secret"), false);
      assert.equal(healthText.includes("key_synthetic_local_secret"), false);
      assert.equal(healthText.includes("key_synthetic_hangyan_secret"), false);
      const health = JSON.parse(healthText);
      assert.equal(health.status, "ok");
      assert.equal(health.mode, "auto");
      assert.equal(health.authEnabled, true);
      assert.equal(health.singleUserOnly, true);

      // Missing and wrong auth headers -> 401
      const noAuth = await fetch(`${proxy.url}/v1/models`);
      assert.equal(noAuth.status, 401);
      const badAuth = await fetch(`${proxy.url}/v1/models`, {
        headers: { authorization: "Bearer tok_synthetic_wrong_value" },
      });
      assert.equal(badAuth.status, 401);

      // Non-loopback CORS preflight -> 403; loopback -> 204
      const evilCors = await fetch(`${proxy.url}/v1/models`, {
        method: "OPTIONS",
        headers: { origin: "https://example.com" },
      });
      assert.equal(evilCors.status, 403);
      assert.equal(evilCors.headers.get("access-control-allow-origin"), null);

      const okCors = await fetch(`${proxy.url}/v1/models`, {
        method: "OPTIONS",
        headers: { origin: "http://localhost:3000" },
      });
      assert.equal(okCors.status, 204);
      assert.equal(okCors.headers.get("access-control-allow-origin"), "http://localhost:3000");

      assert.equal(logs.some((line) => line.includes("tok_synthetic_proxy_secret")), false);
    } finally {
      await proxy.close();
    }
  });
});

describe("local mode (127.0.0.1:18530 adapter)", () => {
  it("handles /v1/models fallback on 401, non-stream block, SSE stream, and conversation isolation", async () => {
    const received = [];
    const mockLocal = await startMockLocalBackend(async (req, res, body) => {
      if (req.url === "/api/desktop/models/options") {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ code: "401", message: "mac required" }));
        return;
      }
      received.push({ url: req.url, auth: req.headers.authorization, body });
      if (req.url === "/api/local/chat/block") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: { content: "hi there", reasoning_content: "thought" },
                finish_reason: "stop",
              },
            ],
          }),
        );
        return;
      }
      if (req.url === "/api/local/chat/stream") {
        res.writeHead(200, { "content-type": "text/event-stream; charset=utf-8" });
        res.write(`data: ${JSON.stringify({ choices: [{ delta: { reasoning_content: "step1" } }] })}\n\n`);
        res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: "hello " } }] })}\n\n`);
        res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: "world" }, finish_reason: "stop" }] })}\n\n`);
        res.write("data: [DONE]\n\n");
        res.end();
        return;
      }
      res.writeHead(404).end();
    });

    const logs = [];
    const cfg = loadConfig({
      LOCAL_PROXY_PORT: "0",
      LOCAL_PROXY_MODE: "local",
      LOCAL_PROXY_UPSTREAM_URL: mockLocal.url,
      LOCAL_PROXY_UPSTREAM_KEY: "key_synthetic_local_1",
      LOCAL_PROXY_MODELS: "aq-gateway-custom-test",
    });
    const proxy = await listen(createProxyServer(cfg, { log: (e) => logs.push(JSON.stringify(e)) }));

    try {
      // GET /v1/models falls back cleanly + includes LOCAL_PROXY_MODELS
      const modelsRes = await fetch(`${proxy.url}/v1/models`);
      assert.equal(modelsRes.status, 200);
      const modelsJson = await modelsRes.json();
      const ids = modelsJson.data.map((m) => m.id);
      assert.ok(ids.includes("aq-gateway-deepseek-v4-flash_xiamendx"));
      assert.ok(ids.includes("aq-gateway-custom-test"));

      // Two unrelated requests starting with identical text must get distinct conversationIds
      // and keep full message history in auto history mode.
      const promptSecret = "TOP_SECRET_USER_PROMPT_991";
      const r1 = await fetch(`${proxy.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          model: "aq-gateway-deepseek-v4-flash_xiamendx",
          messages: [
            { role: "system", content: "be concise" },
            { role: "user", content: "你好" },
            { role: "assistant", content: "你好！" },
            { role: "user", content: promptSecret },
          ],
        }),
      });
      assert.equal(r1.status, 200);
      const j1 = await r1.json();
      assert.equal(j1.object, "chat.completion");
      assert.equal(j1.choices[0].message.content, "hi there");
      assert.equal(j1.choices[0].message.reasoning_content, "thought");

      const r2 = await fetch(`${proxy.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          model: "aq-gateway-deepseek-v4-flash_xiamendx",
          messages: [{ role: "user", content: "你好" }],
        }),
      });
      assert.equal(r2.status, 200);

      assert.equal(received[0].auth, "Bearer key_synthetic_local_1");
      assert.equal(received[0].body.messages.length, 4);
      assert.notEqual(received[0].body.conversationId, received[1].body.conversationId);

      // Explicit x-session-id produces stable conversationId and sends system + last user
      for (let i = 0; i < 2; i += 1) {
        const rs = await fetch(`${proxy.url}/v1/chat/completions`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-session-id": "sess-42" },
          body: JSON.stringify({
            model: "aq-gateway-deepseek-v4-flash_xiamendx",
            messages: [
              { role: "system", content: "sys" },
              { role: "user", content: "first" },
              { role: "assistant", content: "reply" },
              { role: "user", content: `turn-${i}` },
            ],
          }),
        });
        assert.equal(rs.status, 200);
      }
      assert.equal(received[2].body.conversationId, received[3].body.conversationId);
      assert.deepEqual(received[2].body.messages, [
        { role: "system", content: "sys" },
        { role: "user", content: "turn-0" },
      ]);

      // Streaming SSE
      const streamRes = await fetch(`${proxy.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          model: "aq-gateway-deepseek-v4-flash_xiamendx",
          stream: true,
          messages: [{ role: "user", content: "stream me" }],
        }),
      });
      assert.equal(streamRes.status, 200);
      assert.equal(streamRes.headers.get("x-accel-buffering"), "no");
      assert.match(streamRes.headers.get("content-type") || "", /text\/event-stream/);
      const sseText = await streamRes.text();
      assert.ok(sseText.includes('"reasoning_content":"step1"'));
      assert.ok(sseText.includes('"content":"hello "'));
      assert.ok(sseText.includes('"content":"world"'));
      assert.ok(sseText.includes("data: [DONE]\n\n"));

      // Ensure logs never contain user prompts, replies, or upstream key
      const joinedLogs = logs.join("\n");
      assert.equal(joinedLogs.includes(promptSecret), false);
      assert.equal(joinedLogs.includes("hi there"), false);
      assert.equal(joinedLogs.includes("key_synthetic_local_1"), false);
    } finally {
      await proxy.close();
      await mockLocal.close();
    }
  });
});

describe("hangyan & auto modes", () => {
  it("routes hangyan mode with prefix stripping, SSE pass-through, and HANGYAN_TOKEN alias", async () => {
    const seen = [];
    const mockHangyan = await startMockHangyan(async (req, res, body) => {
      if (req.url === "/v1/models/getAvailableModels") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ data: [{ id: "ydy-minimax-m4" }] }));
        return;
      }
      seen.push({ url: req.url, auth: req.headers.authorization, body });
      if (body?.stream) {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(`data: ${JSON.stringify({ id: "c1", choices: [{ delta: { content: "ok-sse" } }] })}\n\n`);
        res.write("data: [DONE]\n\n");
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          id: "c2",
          object: "chat.completion",
          model: body.model,
          choices: [{ index: 0, message: { role: "assistant", content: "ok-json" }, finish_reason: "stop" }],
        }),
      );
    });

    const cfg = loadConfig({
      LOCAL_PROXY_PORT: "0",
      LOCAL_PROXY_MODE: "hangyan",
      HANGYAN_BASE_URL: `${mockHangyan.url}/v1`,
      HANGYAN_TOKEN: "key_synthetic_hangyan_1",
    });
    const proxy = await listen(createProxyServer(cfg, { log: () => {} }));

    try {
      const mRes = await fetch(`${proxy.url}/v1/models`);
      const mJson = await mRes.json();
      assert.deepEqual(
        mJson.data.map((m) => m.id),
        ["ydy-minimax-m4"],
      );

      const jRes = await fetch(`${proxy.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          model: "lingxi-hangyan-ydy-minimax-m4",
          temperature: 0.2,
          messages: [{ role: "user", content: "ping" }],
        }),
      });
      assert.equal(jRes.status, 200);
      const jBody = await jRes.json();
      assert.equal(jBody.choices[0].message.content, "ok-json");
      assert.equal(seen[0].url, "/v1/chat/completions");
      assert.equal(seen[0].auth, "Bearer key_synthetic_hangyan_1");
      assert.equal(seen[0].body.model, "ydy-minimax-m4");
      assert.equal(seen[0].body.temperature, 0.2);

      const sRes = await fetch(`${proxy.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          model: "lingxi-hangyan-ydy-minimax-m4",
          stream: true,
          messages: [{ role: "user", content: "ping" }],
        }),
      });
      assert.equal(sRes.status, 200);
      assert.equal(sRes.headers.get("x-accel-buffering"), "no");
      assert.ok((await sRes.text()).includes("ok-sse"));
    } finally {
      await proxy.close();
      await mockHangyan.close();
    }
  });

  it("routes auto mode correctly and returns 503 for lingxi-hangyan-* when unconfigured", async () => {
    let localHits = 0;
    let hangyanHits = 0;
    const mockLocal = await startMockLocalBackend((req, res) => {
      if (req.url === "/api/desktop/models/options") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ data: [{ modelCode: "aq-gateway-alpha" }] }));
        return;
      }
      localHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ choices: [{ message: { content: "from-local" } }] }));
    });
    const mockHangyan = await startMockHangyan((req, res) => {
      if (req.url === "/v1/models/getAvailableModels") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ data: [{ id: "ydy-beta" }] }));
        return;
      }
      hangyanHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ choices: [{ message: { content: "from-hangyan" } }] }));
    });

    const cfgBoth = loadConfig({
      LOCAL_PROXY_PORT: "0",
      LOCAL_PROXY_MODE: "auto",
      LOCAL_PROXY_UPSTREAM_URL: mockLocal.url,
      HANGYAN_BASE_URL: `${mockHangyan.url}/v1`,
      HANGYAN_API_KEY: "key_synthetic_hangyan_2",
    });
    const proxyBoth = await listen(createProxyServer(cfgBoth, { log: () => {} }));

    const cfgNoHangyan = loadConfig({
      LOCAL_PROXY_PORT: "0",
      LOCAL_PROXY_MODE: "auto",
      LOCAL_PROXY_UPSTREAM_URL: mockLocal.url,
    });
    const proxyNoHangyan = await listen(createProxyServer(cfgNoHangyan, { log: () => {} }));

    try {
      const mJson = await (await fetch(`${proxyBoth.url}/v1/models`)).json();
      assert.deepEqual(
        mJson.data.map((m) => m.id),
        ["aq-gateway-alpha", "lingxi-hangyan-ydy-beta"],
      );

      const rH = await (
        await fetch(`${proxyBoth.url}/v1/chat/completions`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ model: "lingxi-hangyan-ydy-beta", messages: [{ role: "user", content: "hi" }] }),
        })
      ).json();
      assert.equal(rH.choices[0].message.content, "from-hangyan");

      const rL = await (
        await fetch(`${proxyBoth.url}/v1/chat/completions`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ model: "aq-gateway-alpha", messages: [{ role: "user", content: "hi" }] }),
        })
      ).json();
      assert.equal(rL.choices[0].message.content, "from-local");
      assert.equal(hangyanHits, 1);
      assert.equal(localHits, 1);

      const rUnconf = await fetch(`${proxyNoHangyan.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "lingxi-hangyan-ydy-beta", messages: [{ role: "user", content: "hi" }] }),
      });
      assert.equal(rUnconf.status, 503);
      assert.equal((await rUnconf.json()).error.code, "hangyan_not_configured");
    } finally {
      await proxyBoth.close();
      await proxyNoHangyan.close();
      await mockLocal.close();
      await mockHangyan.close();
    }
  });
});

describe("error handling & secret non-leakage", () => {
  it("redacts echoed upstream secrets, enforces body limit, and rejects invalid JSON", async () => {
    const mockLocal = await startMockLocalBackend((req, res) => {
      if (req.url === "/api/local/chat/block") {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            message: 'Bad token Bearer key_synthetic_echo_secret and "apiKey":"key_synthetic_echo_secret"',
          }),
        );
        return;
      }
      if (req.url === "/api/local/chat/stream") {
        res.writeHead(302, { location: "https://example.com/steal" });
        res.end();
        return;
      }
      res.writeHead(404).end();
    });

    const cfg = loadConfig({
      LOCAL_PROXY_PORT: "0",
      LOCAL_PROXY_MODE: "local",
      LOCAL_PROXY_UPSTREAM_URL: mockLocal.url,
      LOCAL_PROXY_UPSTREAM_KEY: "key_synthetic_echo_secret",
      LOCAL_PROXY_MAX_BODY_BYTES: "2048",
    });
    const proxy = await listen(createProxyServer(cfg, { log: () => {} }));

    try {
      const errRes = await fetch(`${proxy.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "aq-gateway-x", messages: [{ role: "user", content: "hi" }] }),
      });
      assert.equal(errRes.status, 400);
      const errText = await errRes.text();
      assert.equal(errText.includes("key_synthetic_echo_secret"), false);
      assert.ok(errText.includes("[REDACTED]"));

      // Redirect must be rejected (never leaks Authorization header)
      const redirRes = await fetch(`${proxy.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "aq-gateway-x", stream: true, messages: [{ role: "user", content: "hi" }] }),
      });
      assert.equal(redirRes.status, 502);

      // Oversized body -> 413
      const bigRes = await fetch(`${proxy.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "aq-gateway-x", messages: [{ role: "user", content: "a".repeat(4000) }] }),
      });
      assert.equal(bigRes.status, 413);

      // Malformed JSON -> 400
      const badJsonRes = await fetch(`${proxy.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{not-json",
      });
      assert.equal(badJsonRes.status, 400);
    } finally {
      await proxy.close();
      await mockLocal.close();
    }
  });
});
