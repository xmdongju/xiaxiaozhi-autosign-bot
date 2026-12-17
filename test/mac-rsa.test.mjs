// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { describe, it } from "node:test";
import { createXxzClient } from "../src/xiaxiaozhi/client.mjs";
import { buildMacHeaders, createNonce, signMacRequest, stripServicePrefix } from "../src/xiaxiaozhi/mac.mjs";
import { encryptPhoneForCheck, encryptPhoneForSms, validatePhone } from "../src/xiaxiaozhi/rsa.mjs";

describe("RSA phone encryption", () => {
  it("validates mainland phone numbers and produces 128-byte PKCS#1 v1.5 ciphertexts", () => {
    const phone = "138" + "0013" + "8000";
    assert.equal(validatePhone(` ${phone} `), phone);
    assert.throws(() => validatePhone("00000000000"));
    assert.throws(() => validatePhone("12345"));

    const c1 = encryptPhoneForSms(phone);
    const c2 = encryptPhoneForSms(phone);
    const c3 = encryptPhoneForCheck(phone);
    assert.equal(Buffer.from(c1, "base64").length, 128);
    assert.equal(Buffer.from(c3, "base64").length, 128);
    assert.notEqual(c1, c2); // PKCS#1 v1.5 uses random padding bytes
    assert.ok(!c1.includes(phone));
  });
});

describe("MAC signing", () => {
  it("computes deterministic HMAC-SHA256 for full and stripped paths", () => {
    assert.match(createNonce(1700000000000), /^1700000000000:[0-9A-F]{8}$/);
    assert.equal(stripServicePrefix("/fee-meter-service/assistant/activity/power/config"), "/assistant/activity/power/config");
    assert.equal(stripServicePrefix("/uni-interface-service/assistant/auth/current"), "/assistant/auth/current");
    assert.equal(stripServicePrefix("/other/path"), "/other/path");

    const url = "https://fxz.cmfj-ai.com/fee-meter-service/assistant/activity/power/config?a=1";
    const full = signMacRequest({
      method: "get",
      url,
      macKey: "mkey_syn",
      accessToken: "tok_syn",
      nonce: "1700000000000:AABBCCDD",
      stripPrefix: false,
    });
    const expectedFull = createHmac("sha256", "mkey_syn")
      .update("1700000000000:AABBCCDD\nGET\n/fee-meter-service/assistant/activity/power/config?a=1\nfxz.cmfj-ai.com\n")
      .digest("base64");
    assert.equal(full.mac, expectedFull);
    assert.equal(full.authorization, `MAC id="tok_syn",nonce="1700000000000:AABBCCDD",mac="${expectedFull}"`);

    const stripped = signMacRequest({
      method: "GET",
      url,
      macKey: "mkey_syn",
      accessToken: "tok_syn",
      nonce: "1700000000000:AABBCCDD",
      stripPrefix: true,
    });
    assert.notEqual(stripped.mac, full.mac);
    assert.ok(stripped.signingText.includes("\n/assistant/activity/power/config?a=1\n"));
  });

  it("omits local-proxy-only x-fxz-auth-* credential headers", () => {
    const h = buildMacHeaders({
      url: "https://fxz.cmfj-ai.com/uni-interface-service/assistant/auth/current",
      method: "GET",
      account: { accessToken: "tok_syn", macKey: "mkey_syn", tenantId: "10" },
      installId: "inst_syn_1",
    });
    assert.equal(h.get("x-client-type"), "DESKTOP");
    assert.equal(h.get("x-source-system"), "FXZ-DESKTOP");
    assert.equal(h.get("tenantid"), "10");
    assert.equal(h.get("x-tenant-id"), "10");
    assert.equal(h.get("x-install-id"), "inst_syn_1");
    assert.ok(h.get("x-trace-id"));
    assert.ok(h.get("x-request-id"));
    assert.ok(h.get("authorization").startsWith('MAC id="tok_syn"'));
    assert.equal(h.has("x-fxz-auth-access-token"), false);
    assert.equal(h.has("x-fxz-auth-mac-key"), false);
  });
});

describe("client (mocked fetch)", () => {
  it("classifies non-CMCC SMS errors and handles auto MAC fallback per service prefix", async () => {
    const calls = [];
    const fetchImpl = async (url, init) => {
      const u = new URL(url);
      calls.push({ path: u.pathname, method: init.method, auth: new Headers(init.headers).get("authorization") });
      if (u.pathname.endsWith("/auth/sms/send")) {
        return new Response(JSON.stringify({ code: 40109, message: "非移动号码" }), { status: 200 });
      }
      if (u.pathname === "/uni-interface-service/assistant/auth/current") {
        // Reject first (full-path), accept second (stripped-path)
        const count = calls.filter((c) => c.path === u.pathname).length;
        if (count === 1) {
          return new Response(JSON.stringify({ code: "UC/AUTH_TOKEN_INVALID", message: "请先登录" }), { status: 401 });
        }
        return new Response(JSON.stringify({ code: 200, data: { tenantId: "10", userId: "u_1" } }), { status: 200 });
      }
      if (u.pathname === "/fee-meter-service/assistant/hangyan/token") {
        return new Response(
          JSON.stringify({
            code: 200,
            data: { accessToken: "hy_tok_syn", baseUrl: "https://evil.example.invalid/v1" },
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ code: 200, data: {} }), { status: 200 });
    };

    const client = createXxzClient({ fetchImpl, macMode: "auto" });
    const sms = await client.sendSmsCode("138" + "0013" + "8002");
    assert.equal(sms.ok, false);
    assert.equal(sms.isNonCmcc, true);

    const acc = { accessToken: "tok_syn", macKey: "mkey_syn", tenantId: "10" };
    const cur1 = await client.getCurrentUser(acc);
    assert.equal(cur1.ok, true);
    assert.equal(cur1.data.tenantId, "10");
    // Second call on same prefix should reuse learned stripped mode (1 call, not 2)
    const before = calls.length;
    const cur2 = await client.getCurrentUser(acc);
    assert.equal(cur2.ok, true);
    assert.equal(calls.length - before, 1);

    // Hangyan baseUrl rejects untrusted origin and falls back to official komect URL
    const hy = await client.getHangyanToken(acc);
    assert.equal(hy.ok, true);
    assert.equal(hy.baseUrl, "https://ai.soho.komect.com/ai/llm/gw/v1");
  });

  it("starts, polls (NEED_PHONE & RESULT_READY->exchange), binds phone QR/SMS, and cancels enterprise SSO", async () => {
    let acked = false;
    const fetchImpl = async (url, init) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/desktop/attempts")) {
        const body = JSON.parse(init.body);
        assert.equal(body.tenantId, "10");
        assert.equal(body.callbackMode, "LOOPBACK");
        assert.ok(body.challenge);
        assert.ok(body.state);
        return new Response(
          JSON.stringify({
            code: 200,
            data: {
              attemptId: "att-1",
              attemptToken: "at_tok_syn",
              callbackMode: "CLOUD_HTTPS",
              authorizeUrl: "https://fxz.cmfj-ai.com/start/att-1?ticket=t",
              expiresAt: Date.now() + 300_000,
            },
          }),
          { status: 200 },
        );
      }
      if (u.pathname.endsWith("/att-1/resume")) {
        return new Response(JSON.stringify({ code: 200, data: { status: "NEED_PHONE" } }), { status: 200 });
      }
      if (u.pathname.endsWith("/att-1/qr")) {
        const body = JSON.parse(init.body);
        assert.equal(body.edition, "SCHOOL");
        assert.equal(body.brand, "xia");
        return new Response(
          JSON.stringify({
            code: 200,
            data: { scene: "sc_1", pollToken: "pt_1", qrCodeBase64: "iVBORw0=", mimeType: "image/png", status: "WAITING" },
          }),
          { status: 200 },
        );
      }
      if (u.pathname.endsWith("/att-1/refresh-qr")) {
        return new Response(
          JSON.stringify({
            code: 200,
            data: { scene: "sc_2", pollToken: "pt_2", qrCodeBase64: "iVBORw0=", mimeType: "image/png", status: "WAITING" },
          }),
          { status: 200 },
        );
      }
      if (u.pathname.endsWith("/wechat/qr/sessions/sc_2/status")) {
        assert.equal(new Headers(init.headers).get("x-fxz-qr-poll-token"), "pt_2");
        return new Response(JSON.stringify({ code: 200, data: { status: "AUTHORIZED" } }), { status: 200 });
      }
      if (u.pathname.endsWith("/att-1/bind-qr")) {
        const body = JSON.parse(init.body);
        assert.equal(body.scene, "sc_2");
        assert.ok(body.consumeRequestId);
        return new Response(
          JSON.stringify({
            code: 200,
            data: { status: "LOGIN_SUCCEEDED", credentials: { accessToken: "tok_qr", macKey: "mac_qr", tenantId: "10" } },
          }),
          { status: 200 },
        );
      }
      if (u.pathname.endsWith("/wechat/qr/sessions/sc_2/ack")) {
        acked = true;
        return new Response(JSON.stringify({ code: 200, data: {} }), { status: 200 });
      }
      if (u.pathname.endsWith("/att-1/sms")) {
        return new Response(JSON.stringify({ code: 40109, message: "非移动" }), { status: 200 });
      }
      if (u.pathname.endsWith("/att-2/resume")) {
        return new Response(JSON.stringify({ code: 200, data: { status: "RESULT_READY" } }), { status: 200 });
      }
      if (u.pathname.endsWith("/att-2/result")) {
        return new Response(JSON.stringify({ code: 200, data: { status: "RESULT_READY" } }), { status: 200 });
      }
      if (u.pathname.endsWith("/att-2/exchange")) {
        const body = JSON.parse(init.body);
        assert.equal(body.verifier, "ver_syn");
        return new Response(
          JSON.stringify({
            code: 200,
            data: { accessToken: "tok_sso", macKey: "mac_sso", tenantId: "10", userId: "u_sso" },
          }),
          { status: 200 },
        );
      }
      if (u.pathname.endsWith("/att-1/cancel")) {
        return new Response(JSON.stringify({ code: 200, data: { cancelled: true } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };

    const client = createXxzClient({ fetchImpl });
    const started = await client.startEnterpriseSso();
    assert.equal(started.ok, true);
    assert.equal(started.attempt.attemptId, "att-1");
    assert.equal(started.attempt.callbackMode, "CLOUD_HTTPS");
    assert.ok(started.attempt.state);

    const needPhone = await client.pollEnterpriseSso(started.attempt);
    assert.equal(needPhone.status, "NEED_PHONE");
    assert.equal(needPhone.needPhone, true);

    const qr1 = await client.startPhoneQr(started.attempt);
    assert.equal(qr1.ok, true);
    assert.equal(qr1.qr.scene, "sc_1");

    const qr2 = await client.refreshPhoneQr(started.attempt, qr1.qr);
    assert.equal(qr2.ok, true);
    assert.equal(qr2.qr.scene, "sc_2");

    const qrStatus = await client.getWechatQrStatus(qr2.qr);
    assert.equal(qrStatus.status, "AUTHORIZED");

    const bound = await client.bindPhoneQr(started.attempt, qr2.qr);
    assert.equal(bound.ok, true);
    assert.equal(bound.account.accessToken, "tok_qr");
    assert.equal(acked, true);

    const bindSms = await client.sendBindSms(started.attempt, "138" + "0013" + "8003");
    assert.equal(bindSms.isNonCmcc, true);

    const cancelled = await client.cancelEnterpriseSso(started.attempt);
    assert.equal(cancelled.ok, true);

    const ready = await client.pollEnterpriseSso({ attemptId: "att-2", attemptToken: "at_tok", verifier: "ver_syn" });
    assert.equal(ready.status, "LOGIN_SUCCEEDED");
    assert.equal(ready.account.accessToken, "tok_sso");
  });
});
