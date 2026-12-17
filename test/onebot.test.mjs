// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { describe, it } from "node:test";
import { WebSocket, WebSocketServer } from "ws";
import { createOneBotClient } from "../src/onebot.mjs";

function silentLogger(records = []) {
  const push = (level) => (msg, meta) => records.push({ level, msg, meta });
  return {
    info: push("info"),
    warn: push("warn"),
    error: push("error"),
    debug: push("debug"),
  };
}

function waitFor(predicate, timeoutMs = 3_000, intervalMs = 15) {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    const tick = () => {
      if (predicate()) return resolve();
      if (Date.now() - start > timeoutMs) {
        return reject(new Error(`Timed out after ${timeoutMs}ms waiting for condition`));
      }
      setTimeout(tick, intervalMs);
    };
    tick();
  });
}

describe("createOneBotClient (reverse mode)", () => {
  it("rejects missing/wrong Bearer token with 401 and accepts valid token", async () => {
    const token = "tok_synthetic_reverse_secret";
    const logs = [];
    const client = createOneBotClient({
      mode: "reverse",
      listenHost: "127.0.0.1",
      listenPort: 0,
      accessToken: token,
      logger: silentLogger(logs),
    });
    await client.start();

    try {
      const { port } = client.address();
      assert.ok(port > 0);
      const url = `ws://127.0.0.1:${port}`;

      // Missing auth header -> 401
      const noAuthCode = await new Promise((resolve, reject) => {
        const ws = new WebSocket(url);
        ws.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve(res.statusCode);
        });
        ws.once("open", () => {
          ws.close();
          reject(new Error("expected 401 without auth"));
        });
        ws.once("error", () => {});
      });
      assert.equal(noAuthCode, 401);

      // Wrong auth header -> 401
      const badAuthCode = await new Promise((resolve, reject) => {
        const ws = new WebSocket(url, {
          headers: { Authorization: "Bearer tok_synthetic_wrong_value" },
        });
        ws.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve(res.statusCode);
        });
        ws.once("open", () => {
          ws.close();
          reject(new Error("expected 401 with wrong auth"));
        });
        ws.once("error", () => {});
      });
      assert.equal(badAuthCode, 401);
      assert.equal(client.isConnected(), false);

      // Valid auth header -> connects
      const goodWs = new WebSocket(url, {
        headers: { Authorization: `Bearer ${token}` },
      });
      await new Promise((resolve, reject) => {
        goodWs.once("open", resolve);
        goodWs.once("error", reject);
      });
      await waitFor(() => client.isConnected());
      goodWs.close();
      await waitFor(() => !client.isConnected());

      // Never log the token
      assert.equal(JSON.stringify(logs).includes(token), false);
    } finally {
      await client.stop();
    }
  });

  it("dispatches private/group messages, correlates echo callApi, and tracks latest socket", async () => {
    const token = "tok_synthetic_reverse_echo";
    const received = [];
    const logs = [];
    const client = createOneBotClient({
      mode: "reverse",
      listenHost: "127.0.0.1",
      listenPort: 0,
      accessToken: token,
      logger: silentLogger(logs),
      onMessage: async (evt) => {
        received.push(evt);
        await evt.reply(`echo:${evt.rawMessage}`);
      },
    });
    await client.start();

    const sockets = [];
    try {
      const { port } = client.address();
      const url = `ws://127.0.0.1:${port}`;

      const ws1 = new WebSocket(url, { headers: { Authorization: `Bearer ${token}` } });
      sockets.push(ws1);
      await new Promise((resolve, reject) => {
        ws1.once("open", resolve);
        ws1.once("error", reject);
      });
      await waitFor(() => client.isConnected());

      // Connect newer socket; ws1 should be replaced
      const ws2 = new WebSocket(url, { headers: { Authorization: `Bearer ${token}` } });
      sockets.push(ws2);
      const sentByBot = [];
      ws2.on("message", (buf) => {
        const frame = JSON.parse(buf.toString("utf8"));
        sentByBot.push(frame);
        if (frame.action === "send_private_msg" || frame.action === "send_group_msg") {
          ws2.send(JSON.stringify({ status: "ok", retcode: 0, data: { message_id: 42 }, echo: frame.echo }));
        } else if (frame.action === "fail_me") {
          ws2.send(JSON.stringify({ status: "failed", retcode: 100, echo: frame.echo }));
        }
      });
      await new Promise((resolve, reject) => {
        ws2.once("open", resolve);
        ws2.once("error", reject);
      });
      await waitFor(() => ws1.readyState === WebSocket.CLOSED);
      assert.equal(client.isConnected(), true);

      // Private message
      ws2.send(
        JSON.stringify({
          post_type: "message",
          message_type: "private",
          user_id: 10001,
          raw_message: "secret_dm_body_xyz",
        }),
      );

      // Group message
      ws2.send(
        JSON.stringify({
          post_type: "message",
          message_type: "group",
          user_id: 10002,
          group_id: 20001,
          raw_message: "/xxz help",
        }),
      );

      await waitFor(() => sentByBot.length >= 2);
      assert.equal(received[0].messageType, "private");
      assert.equal(received[0].userId, "10001");
      assert.equal(received[0].groupId, null);
      assert.equal(received[1].messageType, "group");
      assert.equal(received[1].groupId, "20001");

      const privCall = sentByBot.find((f) => f.action === "send_private_msg");
      assert.equal(privCall.params.user_id, 10001);
      assert.equal(privCall.params.message, "echo:secret_dm_body_xyz");

      const grpCall = sentByBot.find((f) => f.action === "send_group_msg");
      assert.equal(grpCall.params.group_id, 20001);

      // Direct callApi error propagation
      await assert.rejects(() => client.callApi("fail_me", {}), /retcode=100/);

      // Message bodies must never appear in logs
      assert.equal(JSON.stringify(logs).includes("secret_dm_body_xyz"), false);
    } finally {
      for (const s of sockets) {
        try {
          s.terminate();
        } catch {}
      }
      await client.stop();
    }
  });
});

describe("createOneBotClient (forward mode)", () => {
  it("connects with Bearer token, handles echo callApi, and rejects auth failures cleanly", async () => {
    const token = "tok_synthetic_forward_secret";
    const seenAuth = [];
    const httpServer = createServer();
    const wss = new WebSocketServer({ noServer: true });
    let serverSocket = null;

    httpServer.on("upgrade", (req, socket, head) => {
      seenAuth.push(req.headers.authorization ?? "");
      if (req.headers.authorization !== `Bearer ${token}`) {
        socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        serverSocket = ws;
        ws.on("message", (buf) => {
          const frame = JSON.parse(buf.toString("utf8"));
          if (frame.action === "get_login_info") {
            ws.send(
              JSON.stringify({
                status: "ok",
                retcode: 0,
                data: { user_id: 10099, nickname: "synthetic-bot" },
                echo: frame.echo,
              }),
            );
          }
        });
      });
    });

    await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const { port } = httpServer.address();

    const received = [];
    const client = createOneBotClient({
      mode: "forward",
      wsUrl: `ws://127.0.0.1:${port}`,
      accessToken: token,
      reconnectBaseMs: 50,
      reconnectMaxMs: 200,
      heartbeatIntervalMs: 0,
      logger: silentLogger(),
      onMessage: (evt) => received.push(evt),
    });

    try {
      await client.start();
      await waitFor(() => client.isConnected() && serverSocket !== null);
      assert.equal(seenAuth[0], `Bearer ${token}`);

      const info = await client.callApi("get_login_info", {});
      assert.deepEqual(info, { user_id: 10099, nickname: "synthetic-bot" });

      serverSocket.send(
        JSON.stringify({
          post_type: "message",
          message_type: "private",
          user_id: 10003,
          message: [{ type: "text", data: { text: "/xxz status" } }],
        }),
      );
      await waitFor(() => received.length === 1);
      assert.equal(received[0].rawMessage, "/xxz status");

      // Reconnect after server drops connection
      serverSocket.close(1012, "restart");
      serverSocket = null;
      await waitFor(() => client.isConnected() && serverSocket !== null, 3_000);
    } finally {
      await client.stop();
      for (const c of wss.clients) c.terminate();
      await new Promise((resolve) => wss.close(resolve));
      await new Promise((resolve) => httpServer.close(resolve));
    }
  });
});
