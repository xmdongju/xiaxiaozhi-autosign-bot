// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { describe, it } from "node:test";
import { createLogger } from "../src/redact.mjs";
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

  it("retries alternate MAC mode on non-401 !ok, self-heals pinned prefix, pins only on ok, and logs secret-free warn", async () => {
    const fixedNow = 1700000000000;
    const acc = {
      accessToken: "tok_syn_secret_val",
      macKey: "mkey_syn_secret_val",
      phoneCipher: "pc_syn_secret_val",
      tenantId: "10",
    };
    const fakePhone = "138" + "0013" + "8009";
    const warnings = [];
    const logger = createLogger("warn", { write: (_lvl, line) => warnings.push(line) });

    // Helper: detect whether auth header was signed for stripped path.
    const isStrippedSig = (auth, urlStr) => {
      const m = /nonce="([^"]+)",mac="([^"]+)"/.exec(auth || "");
      if (!m) return false;
      const expected = signMacRequest({
        method: "GET",
        url: urlStr,
        macKey: acc.macKey,
        accessToken: acc.accessToken,
        nonce: m[1],
        stripPrefix: true,
      }).mac;
      return m[2] === expected;
    };

    let acceptStrippedOnly = false;
    let bothFail = false;
    let seenModes = [];

    const fetchImpl = async (urlStr, init) => {
      const u = new URL(urlStr);
      const auth = new Headers(init.headers).get("authorization");
      const stripped = isStrippedSig(auth, urlStr);
      seenModes.push(stripped ? "stripped" : "full");

      if (u.pathname === "/fee-meter-service/assistant/hangyan/token") {
        if (bothFail) {
          return new Response(
            JSON.stringify({
              code: "UC/AUTH_TOKEN_EXPIRED",
              message: `会话失效 tok_syn_secret_val phone ${fakePhone} code 998877`,
              data: { detailInfo: "secret_12345" },
            }),
            { status: 200 },
          );
        }
        if (acceptStrippedOnly && !stripped) {
          // Non-401 error (authExpired=false) should still trigger alternate MAC mode retry!
          return new Response(JSON.stringify({ code: "500", message: "gateway sign mismatch" }), { status: 200 });
        }
        return new Response(JSON.stringify({ code: 200, data: { accessToken: "hy_ok" } }), { status: 200 });
      }
      if (u.pathname === "/fee-meter-service/assistant/activity/power/config") {
        return new Response(JSON.stringify({ code: "LOGIN_KICKED_OUT", message: "kicked" }), { status: 200 });
      }
      if (u.pathname === "/fee-meter-service/assistant/activity/power/eligibility") {
        return new Response(JSON.stringify({ code: null, message: "empty failure", data: null }), { status: 200 });
      }
      if (u.pathname === "/fee-meter-service/assistant/activity/power/account/summary") {
        return new Response(JSON.stringify({ code: "", data: { balance: 42 } }), { status: 200 });
      }
      return new Response(JSON.stringify({ code: 200, data: {} }), { status: 200 });
    };

    const client = createXxzClient({ fetchImpl, macMode: "auto", logger, nowImpl: () => fixedNow });

    // 1. First request fails in both modes -> must NOT pin either mode, and warning must be secret-free.
    bothFail = true;
    const failRes = await client.getHangyanToken(acc);
    assert.equal(failRes.ok, false);
    assert.equal(failRes.authExpired, true);
    assert.deepEqual(seenModes, ["full", "stripped"]);
    assert.equal(warnings.length, 2);
    const joinedWarn = warnings.join("\n");
    assert.equal(joinedWarn.includes("tok_syn_secret_val"), false);
    assert.equal(joinedWarn.includes("mkey_syn_secret_val"), false);
    assert.equal(joinedWarn.includes("pc_syn_secret_val"), false);
    assert.equal(joinedWarn.includes(fakePhone), false);
    assert.equal(joinedWarn.includes("998877"), false);
    assert.equal(joinedWarn.includes("secret_12345"), false);
    assert.ok(joinedWarn.includes("detailInfo"));
    assert.ok(joinedWarn.includes('"hasToken":true'));
    assert.ok(joinedWarn.includes('"hasPhoneCipher":true'));
    assert.ok(joinedWarn.includes("UC/AUTH_TOKEN_EXPIRED"));

    // 2. Next request succeeds on full -> pins full.
    bothFail = false;
    acceptStrippedOnly = false;
    seenModes = [];
    const okFull = await client.getHangyanToken(acc);
    assert.equal(okFull.ok, true);
    assert.deepEqual(seenModes, ["full"]);

    // 3. Server flips to require stripped (returning HTTP 200 code 500 on full) -> self-heals even though pinned!
    acceptStrippedOnly = true;
    seenModes = [];
    const okSelfHeal = await client.getHangyanToken(acc);
    assert.equal(okSelfHeal.ok, true);
    assert.deepEqual(seenModes, ["full", "stripped"]);

    // 4. Subsequent call uses newly pinned stripped mode directly (1 request).
    seenModes = [];
    const okPinnedStripped = await client.getHangyanToken(acc);
    assert.equal(okPinnedStripped.ok, true);
    assert.deepEqual(seenModes, ["stripped"]);

    // 5. New auth-failure codes (e.g. LOGIN_KICKED_OUT) & blank/null code handling.
    const act = await client.getActivitySummary(acc);
    assert.equal(act.authExpired, true);
  });

  it("handles blank/null code envelopes and detects JPEG/PNG/WebP QR magic with URL-safe base64 & nested qrSession", async () => {
    // Also verify all newly added auth-failure codes.
    const extraCodes = ["AUTH_FAILED", "UC/AUTH_TOKEN_EXPIRED", "UC/AUTH_TOKEN_INVALID", "LOGIN_KICKED_OUT", "KICKED_OUT", "40301", "40102"];
    let idx = 0;
    const fetchImpl = async (urlStr) => {
      const u = new URL(urlStr);
      if (u.pathname.endsWith("/auth/current")) {
        if (idx < extraCodes.length) {
          return new Response(JSON.stringify({ code: extraCodes[idx], message: "auth err" }), { status: 200 });
        }
        if (idx === extraCodes.length) {
          // Blank code with non-null data -> ok.
          return new Response(JSON.stringify({ code: "", data: { userId: "u_blank_ok" } }), { status: 200 });
        }
        // Blank/null code with no data -> !ok.
        return new Response(JSON.stringify({ code: null }), { status: 200 });
      }
      if (u.pathname.endsWith("/hangyan/token")) {
        // Blank/null code with null data -> treated as !ok (not silently hidden).
        return new Response(JSON.stringify({ code: null, data: null, message: "err" }), { status: 200 });
      }
      if (u.pathname.endsWith("/att-qr/qr")) {
        // Nested data.qrSession, alias qr_code_base64, URL-safe _9j_ (JPEG) mislabeled as image/png, missing padding.
        return new Response(
          JSON.stringify({
            code: 200,
            data: {
              qrSession: {
                scene: "sc_nested",
                poll_token: "pt_nested",
                mimeType: "image/png",
                qr_code_base64: "data:image/png;base64,_9j_4AAQ -_",
              },
            },
          }),
          { status: 200 },
        );
      }
      if (u.pathname.endsWith("/att-qr/refresh-qr")) {
        // Nested data.qr, alias qrCodeImage, WebP magic.
        return new Response(
          JSON.stringify({
            code: 200,
            data: {
              qr: {
                scene: "sc_webp",
                pollToken: "pt_webp",
                qrCodeImage: "UklGRg==",
              },
            },
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ code: 200, data: {} }), { status: 200 });
    };

    const client = createXxzClient({ fetchImpl, macMode: "full" });
    const acc = { accessToken: "tok", macKey: "mac", tenantId: "10" };
    for (idx = 0; idx < extraCodes.length; idx += 1) {
      const r = await client.getCurrentUser(acc);
      assert.equal(r.authExpired, true, `expected authExpired for ${extraCodes[idx]}`);
    }
    idx = extraCodes.length;
    const blankOk = await client.getCurrentUser(acc);
    assert.equal(blankOk.ok, true);
    assert.equal(blankOk.data.userId, "u_blank_ok");

    idx = extraCodes.length + 1;
    const nullEmpty = await client.getCurrentUser(acc);
    assert.equal(nullEmpty.ok, false);

    const nullCode = await client.getHangyanToken(acc);
    assert.equal(nullCode.ok, false);

    const attempt = { attemptId: "att-qr", attemptToken: "at_qr" };
    const qr1 = await client.startPhoneQr(attempt);
    assert.equal(qr1.ok, true);
    assert.equal(qr1.qr.scene, "sc_nested");
    assert.equal(qr1.qr.pollToken, "pt_nested");
    assert.equal(qr1.qr.qrCodeBase64, "/9j/4AAQ+/==");
    assert.equal(qr1.qr.mimeType, "image/jpeg");

    const qr2 = await client.refreshPhoneQr(attempt, qr1.qr);
    assert.equal(qr2.ok, true);
    assert.equal(qr2.qr.scene, "sc_webp");
    assert.equal(qr2.qr.mimeType, "image/webp");
  });

  it("extracts expiry from credObj without outer attemptId/scene shadowing, supports expireTime/expiresIn/+08:00, and skips hangyan/balance", async () => {
    const fixedNow = Date.parse("2026-12-18T11:36:00.000Z");
    const infoLogs = [];
    const logger = createLogger("info", { write: (lvl, line) => { if (lvl === "info") infoLogs.push(line); } });
    const seenPaths = [];
    let mode = "shadow";

    const fetchImpl = async (urlStr) => {
      const u = new URL(urlStr);
      seenPaths.push(u.pathname);
      if (u.pathname.endsWith("/att-e/resume")) {
        if (mode === "shadow") {
          return new Response(
            JSON.stringify({
              code: 200,
              data: {
                attemptId: "att-e",
                status: "LOGIN_SUCCEEDED",
                expiresAt: "2026-12-18T11:37:00.000Z", // +60s outer attempt TTL must be ignored
                credentials: {
                  accessToken: "tok_syn_nested",
                  macKey: "mac_syn_nested",
                  expiresAt: "2026-12-25T11:36:00.000Z",
                  tenantId: "0",
                },
              },
            }),
            { status: 200 },
          );
        }
        if (mode === "no-inner-expiry") {
          return new Response(
            JSON.stringify({
              code: 200,
              data: {
                scene: "sc_outer",
                expiresAt: "2026-12-18T11:37:00.000Z",
                credentials: { accessToken: "tok_syn_2", macKey: "mac_syn_2" },
              },
            }),
            { status: 200 },
          );
        }
        if (mode === "naive-expireTime") {
          return new Response(
            JSON.stringify({
              code: 200,
              data: {
                attemptId: "att-e",
                expiresIn: 60,
                credentials: {
                  accessToken: "tok_syn_3",
                  macKey: "mac_syn_3",
                  expireTime: "2026-12-20 08:00:00",
                },
              },
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            code: 200,
            data: {
              attemptId: "att-e",
              expiresAt: "2026-12-18T11:37:00.000Z",
              credentials: { accessToken: "tok_syn_4", macKey: "mac_syn_4", expires_in: 3600 },
            },
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ code: 200, data: { balance: 100 } }), { status: 200 });
    };

    const client = createXxzClient({ fetchImpl, macMode: "full", nowImpl: () => fixedNow, logger });
    const attempt = { attemptId: "att-e", attemptToken: "at_e" };

    mode = "shadow";
    const r1 = await client.pollEnterpriseSso(attempt);
    assert.equal(r1.account.expiresAt, "2026-12-25T11:36:00.000Z");
    assert.equal(r1.account.tenantId, "0");

    mode = "no-inner-expiry";
    const r2 = await client.pollEnterpriseSso(attempt);
    assert.equal(r2.account.expiresAt, undefined);

    mode = "naive-expireTime";
    const r3 = await client.pollEnterpriseSso(attempt);
    assert.equal(r3.account.expiresAt, "2026-12-20T00:00:00.000Z");

    mode = "relative";
    const r4 = await client.pollEnterpriseSso(attempt);
    assert.equal(r4.account.expiresAt, "2026-12-18T12:36:00.000Z");

    // Verify secret-free info log emitted with credSource/expirySource/expiryKeys and no tokens.
    const joined = infoLogs.join("\n");
    assert.ok(joined.includes("xxz account extracted"));
    assert.ok(joined.includes("credentials"));
    assert.ok(joined.includes("credentials.expiresAt"));
    assert.equal(joined.includes("tok_syn_nested"), false);
    assert.equal(joined.includes("mac_syn_nested"), false);
    assert.equal(joined.includes("att-e"), false);

    // getActivitySummary must NOT call dead /hangyan/balance route and returns hangyanBalance: null.
    seenPaths.length = 0;
    const summary = await client.getActivitySummary({ accessToken: "tok", macKey: "mac", tenantId: "0" });
    assert.equal(summary.ok, true);
    assert.equal(summary.hangyanBalance, null);
    assert.equal(seenPaths.some((p) => p.includes("hangyan/balance")), false);
  });
});
