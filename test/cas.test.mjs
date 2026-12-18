// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { createDecipheriv, randomBytes } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { loadConfig } from "../src/config.mjs";
import { createStore } from "../src/crypto-store.mjs";
import { createLogger, redactText } from "../src/redact.mjs";
import { createScheduler, isAccountExpiringSoon, refreshExpiringAccounts } from "../src/scheduler.mjs";
import {
  CAS_TGC_COOKIE,
  CAS_TGC_FIELD,
  DEFAULT_CAS_ORIGIN,
  DEFAULT_FXZ_ORIGIN,
  createOriginCookieJar,
  encryptCasPassword,
  extractOAuthConsentAction,
  parseCasLoginPage,
  summarizeConsentForms,
} from "../src/xiaxiaozhi/cas.mjs";
import { runCheckinForAccount, runDailyCheckinBatch } from "../src/xiaxiaozhi/checkin.mjs";
import { createXxzClient } from "../src/xiaxiaozhi/client.mjs";

const SYNTHETIC_SALT = "AbCdEfGh12345678";
const SYNTHETIC_PREFIX = "A".repeat(64);
const SYNTHETIC_IV = "1234567890abcdef";
const SYNTHETIC_SID = "22920260000001";
const SYNTHETIC_PWD = "P@ss_Syn!测试99";
const SYNTHETIC_TGC_OLD = "TGT-syn-old-111111";
const SYNTHETIC_TGC_NEW = "TGT-syn-new-222222";
const SYNTHETIC_COMPLETION = "cmp_syn_relay_999";

function decryptCasPassword(b64, salt, iv) {
  const decipher = createDecipheriv("aes-128-cbc", Buffer.from(salt, "utf8"), Buffer.from(iv, "utf8"));
  const plain = Buffer.concat([decipher.update(Buffer.from(b64, "base64")), decipher.final()]);
  return plain.toString("utf8");
}

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function htmlResp(html, status = 200, extraHeaders = []) {
  const headers = new Headers({ "content-type": "text/html; charset=utf-8" });
  for (const [k, v] of extraHeaders) headers.append(k, v);
  return new Response(html, { status, headers });
}

function redirectResp(location, status = 302, extraHeaders = []) {
  const headers = new Headers({ location });
  for (const [k, v] of extraHeaders) headers.append(k, v);
  return new Response(null, { status, headers });
}

async function withTempDir(fn) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "xxz-cas-test-"));
  try {
    await fn(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

describe("CAS AES-CBC encryption & HTML parser", () => {
  it("encrypts password with 64-byte prefix + AES-CBC-PKCS7 matching XMU IDS", () => {
    const cipherB64 = encryptCasPassword(SYNTHETIC_PWD, SYNTHETIC_SALT, {
      prefix: SYNTHETIC_PREFIX,
      iv: SYNTHETIC_IV,
    });
    const decrypted = decryptCasPassword(cipherB64, SYNTHETIC_SALT, SYNTHETIC_IV);
    assert.equal(decrypted.slice(0, 64), SYNTHETIC_PREFIX);
    assert.equal(decrypted.slice(64), SYNTHETIC_PWD);

    // Random IV/prefix by default produces different ciphertexts across calls.
    const r1 = encryptCasPassword(SYNTHETIC_PWD, SYNTHETIC_SALT);
    const r2 = encryptCasPassword(SYNTHETIC_PWD, SYNTHETIC_SALT);
    assert.notEqual(r1, r2);

    assert.throws(() => encryptCasPassword(SYNTHETIC_PWD, "short"), /salt length/i);
  });

  it("parses form fields without false-positive on hidden captcha placeholder", () => {
    const html = `
      <form id="pwdFromId" action="/authserver/login?service=https%3A%2F%2Ffxz.cmfj-ai.com%2Fcb">
        <input type="hidden" name="execution" value="e1s1"/>
        <input type="hidden" id="pwdEncryptSalt" value="${SYNTHETIC_SALT}"/>
        <img id="captchaImg" src="" style="display: none;" />
        <script>var needCaptcha = false;</script>
      </form>`;
    const parsed = parseCasLoginPage(html, `${DEFAULT_CAS_ORIGIN}/authserver/login`);
    assert.equal(parsed.hasForm, true);
    assert.equal(parsed.execution, "e1s1");
    assert.equal(parsed.salt, SYNTHETIC_SALT);
    assert.equal(parsed.isCaptchaOrMfa, false);
    assert.equal(parsed.actionUrl, `${DEFAULT_CAS_ORIGIN}/authserver/login?service=https%3A%2F%2Ffxz.cmfj-ai.com%2Fcb`);
  });

  it("detects active CAPTCHA/MFA markers and kickout page", () => {
    assert.equal(
      parseCasLoginPage(`<form id="pwdFromId"><script>needCaptcha: true</script></form>`).isCaptchaOrMfa,
      true,
    );
    assert.equal(
      parseCasLoginPage(`<img src="/authserver/getCaptcha.htl?123" />`).isCaptchaOrMfa,
      true,
    );
    assert.equal(
      parseCasLoginPage(`<div id="showErrorTip">您的账号存在安全风险，请进行二次认证</div>`).isCaptchaOrMfa,
      true,
    );
    const kick = parseCasLoginPage(
      `<div class="kick-out-content"><form id="continue"><input name="execution" value="e1s2"/></form></div>`,
    );
    assert.equal(kick.isKickout, true);
    assert.equal(kick.kickoutExecution, "e1s2");
  });
});

describe("strict per-origin cookie jar", () => {
  it("isolates CAS TGC and __Secure-fxz_enterprise_* strictly by origin, path, and Secure", () => {
    const jar = createOriginCookieJar();
    jar.setCookie(
      `${DEFAULT_CAS_ORIGIN}/authserver/login`,
      `${CAS_TGC_COOKIE}=${SYNTHETIC_TGC_OLD}; Path=/authserver; Secure; HttpOnly`,
    );
    jar.setCookie(
      `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/a1`,
      `__Secure-fxz_enterprise_abc=ent_cookie_1; Path=/; Secure; HttpOnly`,
    );
    // Reject widened parent-domain cookie and non-Secure __Secure- cookie.
    assert.equal(
      jar.setCookie(`${DEFAULT_CAS_ORIGIN}/authserver/login`, `evil=1; Domain=.xmu.edu.cn; Path=/`),
      false,
    );
    assert.equal(
      jar.setCookie("http://fxz.cmfj-ai.com/", "__Secure-bad=1; Path=/; Secure"),
      false,
    );

    // CAS TGC sent only to https://ids.xmu.edu.cn/authserver*
    assert.equal(jar.getCookieHeader(`${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize`), `${CAS_TGC_COOKIE}=${SYNTHETIC_TGC_OLD}`);
    assert.equal(jar.getCookieHeader(`${DEFAULT_CAS_ORIGIN}/other`), "");
    assert.equal(jar.getCookieHeader("http://ids.xmu.edu.cn/authserver/login"), "");
    assert.equal(jar.getCookieHeader("https://jw.xmu.edu.cn/authserver/login"), "");

    // fxz never receives CAS TGC; only gets its own __Secure- cookie.
    assert.equal(
      jar.getCookieHeader(`${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/callback/xmu`),
      "__Secure-fxz_enterprise_abc=ent_cookie_1",
    );
    assert.equal(jar.getCookieHeader(`${DEFAULT_FXZ_ORIGIN}/`).includes(CAS_TGC_COOKIE), false);

    // Max-Age=0 deletes cookie.
    jar.setCookie(`${DEFAULT_CAS_ORIGIN}/authserver/login`, `${CAS_TGC_COOKIE}=; Path=/authserver; Max-Age=0`);
    assert.equal(jar.getCookie(DEFAULT_CAS_ORIGIN, CAS_TGC_COOKIE, "/authserver"), null);
  });
});

describe("loginWithCas end-to-end (mocked fetch)", () => {
  it("exchanges existing CAS TGC silently, never sends it to fxz, never hits 127.0.0.1, and calls /relay-resume first", async () => {
    const calls = [];
    let attemptState = "";

    const fetchImpl = async (urlStr, init = {}) => {
      const url = new URL(urlStr);
      assert.notEqual(url.hostname, "127.0.0.1", "must never connect to loopback relay");
      const headers = new Headers(init.headers);
      const cookie = headers.get("cookie") || "";
      const method = (init.method || "GET").toUpperCase();
      calls.push({ method, host: url.hostname, path: url.pathname, cookie });

      if (url.hostname === "fxz.cmfj-ai.com") {
        assert.equal(cookie.includes(CAS_TGC_COOKIE), false, "CAS TGC leaked to fxz");
      }

      if (method === "POST" && url.pathname.endsWith("/enterprise/desktop/attempts")) {
        const body = JSON.parse(init.body);
        attemptState = body.state;
        return jsonResp({
          code: "200",
          data: {
            attemptId: "att_1",
            attemptToken: "at_tok_1",
            authorizeUrl: `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/att_1?ticket=tk1`,
          },
        });
      }
      if (url.pathname.endsWith("/oauth/start/att_1")) {
        return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize?state=s1`, 302, [
          ["set-cookie", "__Secure-fxz_enterprise_1=fxz_sess_1; Path=/; Secure; HttpOnly"],
        ]);
      }
      if (url.hostname === "ids.xmu.edu.cn" && url.pathname === "/authserver/oauth2.0/authorize") {
        assert.ok(cookie.includes(`${CAS_TGC_COOKIE}=${SYNTHETIC_TGC_OLD}`));
        assert.equal(cookie.includes("__Secure-fxz_enterprise_1"), false);
        return redirectResp(`${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/callback/xmu?code=authc1&state=s1`, 302);
      }
      if (url.pathname.endsWith("/oauth/callback/xmu")) {
        assert.ok(cookie.includes("__Secure-fxz_enterprise_1=fxz_sess_1"));
        return redirectResp(
          `http://127.0.0.1:18530/api/desktop/auth/enterprise/oauth/relay?completion=${SYNTHETIC_COMPLETION}&state=${attemptState}`,
          302,
        );
      }
      if (method === "POST" && url.pathname.endsWith("/attempts/att_1/relay-resume")) {
        const body = JSON.parse(init.body);
        assert.equal(body.completion, SYNTHETIC_COMPLETION);
        // Simulate empty data 200 to verify /result -> /exchange still follows when completion is present.
        return jsonResp({ code: "200", data: {} });
      }
      if (method === "POST" && url.pathname.endsWith("/attempts/att_1/result")) {
        return jsonResp({ code: "200", data: { status: "RESULT_READY" } });
      }
      if (method === "POST" && url.pathname.endsWith("/attempts/att_1/exchange")) {
        return jsonResp({
          code: "200",
          data: { accessToken: "tok_syn_cas_ok", macKey: "mac_syn_cas_ok", uid: "u_cas_1" },
        });
      }
      throw new Error(`Unexpected call: ${method} ${urlStr}`);
    };

    const client = createXxzClient({ fetchImpl });
    const res = await client.loginWithCas({ [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD });
    assert.equal(res.status, "OK");
    assert.equal(res.account.accessToken, "tok_syn_cas_ok");
    assert.equal(res[CAS_TGC_FIELD], SYNTHETIC_TGC_OLD);

    const postPaths = calls.filter((c) => c.method === "POST").map((c) => c.path);
    assert.ok(postPaths[1].endsWith("/relay-resume"));
    assert.ok(postPaths[2].endsWith("/result"));
    assert.ok(postPaths[3].endsWith("/exchange"));
  });

  it("falls back to password POST, handles kickout, and returns NEED_PHONE with rotated TGC", async () => {
    let seenForm = null;
    let attemptState = "";

    const fetchImpl = async (urlStr, init = {}) => {
      const url = new URL(urlStr);
      const method = (init.method || "GET").toUpperCase();
      const headers = new Headers(init.headers);
      const cookie = headers.get("cookie") || "";

      if (method === "POST" && url.pathname.endsWith("/enterprise/desktop/attempts")) {
        attemptState = JSON.parse(init.body).state;
        return jsonResp({
          code: "200",
          data: {
            attemptId: "att_2",
            attemptToken: "at_tok_2",
            authorizeUrl: `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/att_2`,
          },
        });
      }
      if (url.pathname.endsWith("/oauth/start/att_2")) {
        return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/login?service=xmu_oauth`, 302, [
          ["set-cookie", "__Secure-fxz_enterprise_2=fxz_sess_2; Path=/; Secure"],
        ]);
      }
      if (method === "GET" && url.pathname === "/authserver/login") {
        return htmlResp(
          `<form id="pwdFromId" action="/authserver/login?service=xmu_oauth">
             <input name="execution" value="exec_1"/>
             <input id="pwdEncryptSalt" value="${SYNTHETIC_SALT}"/>
           </form>`,
        );
      }
      if (method === "POST" && url.pathname === "/authserver/login") {
        const params = new URLSearchParams(init.body);
        if (params.get("_eventId") === "submit") {
          seenForm = Object.fromEntries(params.entries());
          // Return single-session kickout page.
          return htmlResp(
            `<div class="kick-out-content"><form id="continue"><input name="execution" value="exec_kick"/><input name="_eventId" value="continue"/></form></div>`,
          );
        }
        assert.equal(params.get("_eventId"), "continue");
        assert.equal(params.get("execution"), "exec_kick");
        return redirectResp(`${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/callback/xmu`, 302, [
          ["set-cookie", `${CAS_TGC_COOKIE}=${SYNTHETIC_TGC_NEW}; Path=/authserver; Secure; HttpOnly`],
        ]);
      }
      if (url.pathname.endsWith("/oauth/callback/xmu")) {
        assert.equal(cookie.includes(CAS_TGC_COOKIE), false);
        return redirectResp(
          `http://127.0.0.1:18530/api/desktop/auth/enterprise/oauth/relay?completion=cmp_np&state=${attemptState}`,
          302,
        );
      }
      if (method === "POST" && url.pathname.endsWith("/attempts/att_2/relay-resume")) {
        return jsonResp({ code: "200", data: { status: "NEED_PHONE" } });
      }
      throw new Error(`Unexpected call: ${method} ${urlStr}`);
    };

    const client = createXxzClient({ fetchImpl });
    const res = await client.loginWithCas({
      casStudentId: SYNTHETIC_SID,
      casPassword: SYNTHETIC_PWD,
    });
    assert.equal(res.status, "NEED_PHONE");
    assert.equal(res.attempt.attemptId, "att_2");
    assert.equal(res[CAS_TGC_FIELD], SYNTHETIC_TGC_NEW);
    assert.equal(seenForm.lt, "");
    assert.equal(seenForm.cllt, "userNameLogin");
    assert.equal(seenForm.dllt, "generalLogin");
    assert.equal(seenForm.execution, "exec_1");
    assert.equal(seenForm._eventId, "submit");
    assert.equal(seenForm.rmShown, "1");
    assert.equal(seenForm.username, SYNTHETIC_SID);
    assert.equal(seenForm.captcha, "");
    // Note: first 16 bytes absorb random IV; remaining blocks (>=16) contain 48 prefix bytes + UTF-8 password.
    const rawDec = decryptCasPassword(seenForm.password, SYNTHETIC_SALT, "0".repeat(16));
    assert.ok(rawDec.endsWith(SYNTHETIC_PWD));
    assert.notEqual(seenForm.password, SYNTHETIC_PWD);
  });

  it("returns CAPTCHA_REQUIRED when salt is missing or MFA shown, and cancels attempt", async () => {
    let cancelled = false;
    const fetchImpl = async (urlStr, init = {}) => {
      const url = new URL(urlStr);
      const method = (init.method || "GET").toUpperCase();
      if (method === "POST" && url.pathname.endsWith("/enterprise/desktop/attempts")) {
        return jsonResp({
          code: "200",
          data: {
            attemptId: "att_cap",
            attemptToken: "at_cap",
            authorizeUrl: `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/att_cap`,
          },
        });
      }
      if (url.pathname.endsWith("/oauth/start/att_cap")) {
        return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/login`, 302);
      }
      if (url.pathname === "/authserver/login") {
        // Missing pwdEncryptSalt -> CAPTCHA_REQUIRED
        return htmlResp(`<form id="pwdFromId"><input name="execution" value="e1"/></form>`);
      }
      if (method === "POST" && url.pathname.endsWith("/attempts/att_cap/cancel")) {
        cancelled = true;
        return jsonResp({ code: "200", data: { cancelled: true } });
      }
      throw new Error(`Unexpected: ${method} ${urlStr}`);
    };

    const client = createXxzClient({ fetchImpl });
    const res = await client.loginWithCas({
      casStudentId: SYNTHETIC_SID,
      casPassword: SYNTHETIC_PWD,
    });
    assert.equal(res.status, "CAPTCHA_REQUIRED");
    assert.equal(cancelled, true);
    assert.equal(res.message.includes(SYNTHETIC_PWD), false);
    assert.equal(res.message.includes(SYNTHETIC_SID), false);
  });
});

describe("encrypted CAS persistence, redaction, and scheduler auto-relogin", () => {
  it("encrypts CAS fields at rest, preserves on partial update, and wipes completely on logout", async () => {
    await withTempDir(async (dir) => {
      const key = randomBytes(32);
      const store = createStore({ dataDir: dir, masterKey: key });
      const saved = await store.saveAccount("100099999", {
        accessToken: "tok_syn_1",
        macKey: "mac_syn_1",
        casStudentId: SYNTHETIC_SID,
        casPassword: SYNTHETIC_PWD,
        [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD,
      });
      assert.equal(saved.casStudentId, SYNTHETIC_SID);
      assert.equal(saved.casPassword, SYNTHETIC_PWD);
      assert.equal(saved[CAS_TGC_FIELD], SYNTHETIC_TGC_OLD);

      const raw = await fs.readFile(path.join(dir, "accounts.enc.json"), "utf8");
      assert.equal(raw.includes(SYNTHETIC_SID), false);
      assert.equal(raw.includes(SYNTHETIC_PWD), false);
      assert.equal(raw.includes(SYNTHETIC_TGC_OLD), false);

      // Partial save without CAS keys preserves them, and explicit undefined also preserves them.
      await store.saveAccount("100099999", {
        accessToken: "tok_syn_2",
        macKey: "mac_syn_2",
        casStudentId: undefined,
        casPassword: undefined,
        [CAS_TGC_FIELD]: undefined,
      });
      const fetched = await store.getAccount("100099999");
      assert.equal(fetched.accessToken, "tok_syn_2");
      assert.equal(fetched.casStudentId, SYNTHETIC_SID);
      assert.equal(fetched.casPassword, SYNTHETIC_PWD);
      assert.equal(fetched[CAS_TGC_FIELD], SYNTHETIC_TGC_OLD);

      // clearCasCredentials removes only CAS fields.
      const cleared = await store.clearCasCredentials("100099999");
      assert.equal("casStudentId" in cleared, false);
      assert.equal("casPassword" in cleared, false);
      assert.equal(CAS_TGC_FIELD in cleared, false);
      assert.equal(cleared.accessToken, "tok_syn_2");

      // Re-save and verify deleteAccount wipes everything.
      await store.saveAccount("100099999", {
        accessToken: "tok_syn_3",
        macKey: "mac_syn_3",
        casStudentId: SYNTHETIC_SID,
        casPassword: SYNTHETIC_PWD,
        [CAS_TGC_FIELD]: SYNTHETIC_TGC_NEW,
      });
      assert.equal(await store.deleteAccount("100099999"), true);
      assert.equal(await store.getAccount("100099999"), null);
      const rawAfter = await fs.readFile(path.join(dir, "accounts.enc.json"), "utf8");
      assert.equal(rawAfter.includes(SYNTHETIC_SID), false);
      assert.equal(rawAfter.includes(SYNTHETIC_PWD), false);
      assert.equal(rawAfter.includes(SYNTHETIC_TGC_NEW), false);
    });
  });

  it("scrubs CAS TGC, casPassword, casStudentId, and completion from text and logs", () => {
    const sample = JSON.stringify({
      casPassword: SYNTHETIC_PWD,
      casStudentId: SYNTHETIC_SID,
      [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD,
      cookie: `${CAS_TGC_COOKIE}=${SYNTHETIC_TGC_NEW}; Path=/authserver`,
      relay: `http://127.0.0.1:18530/relay?completion=${SYNTHETIC_COMPLETION}&ok=1`,
      inline: `completion=${SYNTHETIC_COMPLETION} casPassword=${SYNTHETIC_PWD}`,
    });
    const out = redactText(sample);
    assert.equal(out.includes(SYNTHETIC_PWD), false);
    assert.equal(out.includes(SYNTHETIC_SID), false);
    assert.equal(out.includes(SYNTHETIC_TGC_OLD), false);
    assert.equal(out.includes(SYNTHETIC_TGC_NEW), false);
    assert.equal(out.includes(SYNTHETIC_COMPLETION), false);
    assert.ok(out.includes("ok=1"));

    const lines = [];
    const logger = createLogger("info", { write: (_l, line) => lines.push(line) });
    logger.info("event", { casPassword: SYNTHETIC_PWD, casStudentId: SYNTHETIC_SID, [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD });
    assert.equal(lines[0].includes(SYNTHETIC_PWD), false);
    assert.equal(lines[0].includes(SYNTHETIC_SID), false);
    assert.equal(lines[0].includes(SYNTHETIC_TGC_OLD), false);

    const cfg = loadConfig({ XXZ_MASTER_KEY: randomBytes(32).toString("hex"), CAS_REAUTH_LEAD_SEC: "900", CAS_ALLOW_KICKOUT: "false" });
    assert.equal(cfg.casReauthLeadSec, 900);
    assert.equal(cfg.casAllowKickout, false);
  });

  it("silently re-authenticates expiring/expired opted-in accounts during batch and records non-secret failures", async () => {
    await withTempDir(async (dir) => {
      const store = createStore({ dataDir: dir, masterKey: randomBytes(32) });
      const now = new Date("2026-12-18T00:10:00Z");
      const expiredIso = new Date(now.getTime() - 60_000).toISOString();
      const futureIso = new Date(now.getTime() + 7_200_000).toISOString();

      await store.saveAccount("100010001", {
        accessToken: "tok_old_1",
        macKey: "mac_old_1",
        uid: "u1",
        expiresAt: expiredIso,
        autoCheckin: true,
        casStudentId: SYNTHETIC_SID,
        casPassword: SYNTHETIC_PWD,
        [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD,
      });
      await store.saveAccount("100020002", {
        accessToken: "tok_old_2",
        macKey: "mac_old_2",
        uid: "u2",
        expiresAt: futureIso,
        autoCheckin: true,
        casStudentId: "22920260000002",
        casPassword: "pw_syn_captcha_only",
      });
      await store.saveAccount("100030003", {
        accessToken: "tok_old_3",
        macKey: "mac_old_3",
        uid: "u3",
        expiresAt: expiredIso,
        autoCheckin: false, // opted out -> never touched
        casStudentId: "22920260000003",
        casPassword: "pw_syn_optout",
      });

      const reloginCalls = [];
      let cancelledNeedPhone = 0;
      const client = {
        async loginWithCas(opts) {
          reloginCalls.push(opts.casStudentId);
          if (opts.casStudentId === SYNTHETIC_SID) {
            return {
              status: "OK",
              account: { accessToken: "tok_new_1", macKey: "mac_new_1", uid: "u1", expiresAt: futureIso },
              [CAS_TGC_FIELD]: SYNTHETIC_TGC_NEW,
              message: "ok",
            };
          }
          if (opts.casStudentId === "22920260000002") {
            return { status: "CAPTCHA_REQUIRED", message: "captcha" };
          }
          return { status: "NEED_PHONE", attempt: { attemptId: "np_1" }, message: "need phone" };
        },
        async cancelEnterpriseSso() {
          cancelledNeedPhone += 1;
          return { ok: true };
        },
        async getActivitySummary(acc) {
          if (acc.accessToken === "tok_new_1") {
            return { ok: true, config: { enabled: true }, eligibility: { dailyGift: { canReceive: true, amount: 5_000_000 } } };
          }
          return { ok: false, authExpired: true };
        },
        async receiveGift() {
          return { ok: true, outcome: "claimed", credit: 5_000_000, message: "ok" };
        },
      };

      assert.equal(isAccountExpiringSoon(await store.getAccount("100010001"), { nowMs: now.getTime() }), true);
      assert.equal(isAccountExpiringSoon(await store.getAccount("100020002"), { nowMs: now.getTime() }), false);

      const batch = await runDailyCheckinBatch({ client, store, now });
      assert.equal(batch.total, 2);
      assert.equal(batch.claimed, 1);
      assert.equal(batch.authExpired, 1);
      assert.deepEqual(reloginCalls, [SYNTHETIC_SID, "22920260000002"]);

      const refreshed = await store.getAccount("100010001");
      assert.equal(refreshed.accessToken, "tok_new_1");
      assert.equal(refreshed[CAS_TGC_FIELD], SYNTHETIC_TGC_NEW);
      assert.equal(refreshed.casPassword, SYNTHETIC_PWD);

      const audit = await store.getCheckinAudit("2026-12-18");
      const auditRaw = JSON.stringify(audit);
      assert.equal(auditRaw.includes(SYNTHETIC_PWD), false);
      assert.equal(auditRaw.includes("pw_syn_captcha_only"), false);
      assert.ok(audit.some((e) => e.status === "auth_expired" && e.message.includes("验证码")));

      // Verify refreshExpiringAccounts + NEED_PHONE cancels dangling attempt.
      await store.saveAccount("100040004", {
        accessToken: "tok_old_4",
        macKey: "mac_old_4",
        expiresAt: expiredIso,
        autoCheckin: true,
        casStudentId: "22920260000004",
        casPassword: "pw_syn_np",
      });
      const rSummary = await refreshExpiringAccounts({ client, store, nowMs: now.getTime(), recordAudit: true });
      assert.equal(rSummary.failed, 1);
      assert.equal(cancelledNeedPhone, 1);

      // Manual runCheckinForAccount does not relogin when allowCasRelogin is false (default).
      const beforeCalls = reloginCalls.length;
      const manual = await runCheckinForAccount({
        client,
        store,
        account: { qq: "100050005", accessToken: "tok_5", macKey: "mac_5", [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD },
        now,
      });
      assert.equal(manual.status, "auth_expired");
      assert.equal(reloginCalls.length, beforeCalls);
    });
  });

  it("aborts 307/308 cross-origin POST redirects without forwarding the form body", async () => {
    for (const statusCode of [307, 308]) {
      let forwardedCrossOrigin = false;
      let cancelled = false;
      const fetchImpl = async (urlStr, init = {}) => {
        const url = new URL(urlStr);
        const method = (init.method || "GET").toUpperCase();
        if (method === "POST" && url.pathname.endsWith("/enterprise/desktop/attempts")) {
          return jsonResp({
            code: "200",
            data: {
              attemptId: `att_${statusCode}`,
              attemptToken: "at_tok",
              authorizeUrl: `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/att_${statusCode}`,
            },
          });
        }
        if (url.pathname.includes("/oauth/start/")) {
          return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/login`, 302);
        }
        if (method === "GET" && url.pathname === "/authserver/login") {
          return htmlResp(
            `<form id="pwdFromId"><input name="execution" value="e1"/><input id="pwdEncryptSalt" value="${SYNTHETIC_SALT}"/></form>`,
          );
        }
        if (method === "POST" && url.pathname === "/authserver/login") {
          return redirectResp(`${DEFAULT_FXZ_ORIGIN}/unexpected-sink`, statusCode);
        }
        if (url.pathname === "/unexpected-sink") {
          forwardedCrossOrigin = true;
          return jsonResp({ ok: true });
        }
        if (method === "POST" && url.pathname.endsWith("/cancel")) {
          cancelled = true;
          return jsonResp({ code: "200", data: { cancelled: true } });
        }
        throw new Error(`Unexpected: ${method} ${urlStr}`);
      };
      const client = createXxzClient({ fetchImpl });
      const res = await client.loginWithCas({ casStudentId: SYNTHETIC_SID, casPassword: SYNTHETIC_PWD });
      assert.equal(res.status, "ERROR");
      assert.equal(forwardedCrossOrigin, false);
      assert.equal(cancelled, true);
    }
  });

  it("forwards allowKickout=false through batch and avoids double-reauth on a scheduler tick", async () => {
    await withTempDir(async (dir) => {
      const store = createStore({ dataDir: dir, masterKey: randomBytes(32) });
      const nowMs = Date.parse("2026-12-18T00:09:59.950Z"); // 08:09:59.95 CST -> fires in 1s min delay
      await store.saveAccount("100088888", {
        accessToken: "tok_exp",
        macKey: "mac_exp",
        expiresAt: new Date(nowMs - 10_000).toISOString(),
        autoCheckin: true,
        casStudentId: SYNTHETIC_SID,
        casPassword: SYNTHETIC_PWD,
      });

      const seenOpts = [];
      const client = {
        async loginWithCas(opts) {
          seenOpts.push(opts.allowKickout);
          return { status: "AUTH_FAILED", message: "failed" };
        },
        async getActivitySummary() {
          return { ok: false, authExpired: true };
        },
      };

      // Direct batch forwards allowKickout=false and respects skipReloginQqs.
      await runDailyCheckinBatch({
        client,
        store,
        now: new Date(nowMs),
        allowKickout: false,
      });
      assert.deepEqual(seenOpts, [false]);

      await runDailyCheckinBatch({
        client,
        store,
        now: new Date(nowMs),
        allowKickout: false,
        skipReloginQqs: new Set(["100088888"]),
      });
      assert.deepEqual(seenOpts, [false]);

      // Scheduler with onRun calling runDailyCheckinBatch does NOT call refreshExpiringAccounts
      // redundantly on the same tick (only 1 loginWithCas attempt, not 2).
      seenOpts.length = 0;
      let ran = false;
      const donePromise = new Promise((resolve) => {
        const sched = createScheduler({
          hour: 8,
          minute: 10,
          client,
          store,
          allowKickout: false,
          nowImpl: () => nowMs,
          onRun: async ({ allowKickout }) => {
            ran = true;
            await runDailyCheckinBatch({ client, store, now: new Date(nowMs), allowKickout });
            sched.stop();
            resolve();
          },
        });
        sched.start();
      });
      await donePromise;
      assert.equal(ran, true);
      assert.deepEqual(seenOpts, [false]);
    });
  });
});

describe("OAuth 2.0 consent page auto-approval (#114)", () => {
  const CONSENT_HTML = `
    <html><head><title>厦门大学统一身份认证</title></head><body>
      <form id="denyForm" method="post" action="/authserver/oauth2.0/authorize?client_id=1">
        <input type="hidden" name="user_oauth_approval" value="false" />
        <input type="hidden" name="deny_token" value="SECRET_DENY_VAL_999" />
        <button type="submit" name="deny" value="1">拒绝</button>
      </form>
      <form id="confirmationForm" method="post" action="/authserver/oauth2.0/confirm?state=SECRET_QS_777">
        <input type="hidden" name="user_oauth_approval" value="" />
        <input type="hidden" name="_csrf" value="tok&amp;quot;val&amp;1" />
        <input type="hidden" name="client_secret_like" value="SECRET_HIDDEN_VAL_888" />
        <input type="checkbox" name="scope.profile" value="true" checked />
        <input type="checkbox" name="scope.optional" value="true" />
        <input type="checkbox" name="scope.disabled" value="true" checked disabled />
        <button type="submit" name="cancel" value="1">取消</button>
        <button type="submit" name="authorize" value="yes">同意授权</button>
      </form>
    </body></html>`;

  it("(a) auto-submits approval POST after password login, skips deny form, and keeps headers/TGC off fxz", async () => {
    let attemptState = "";
    let consentPost = null;
    let fxzCallbackHeaders = null;

    const fetchImpl = async (urlStr, init = {}) => {
      const url = new URL(urlStr);
      const method = (init.method || "GET").toUpperCase();
      const headers = new Headers(init.headers);
      if (url.hostname === "fxz.cmfj-ai.com") {
        assert.equal((headers.get("cookie") || "").includes(CAS_TGC_COOKIE), false);
      }

      if (method === "POST" && url.pathname.endsWith("/enterprise/desktop/attempts")) {
        attemptState = JSON.parse(init.body).state;
        return jsonResp({
          code: "200",
          data: {
            attemptId: "att_con",
            attemptToken: "at_con",
            authorizeUrl: `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/att_con`,
          },
        });
      }
      if (url.pathname.endsWith("/oauth/start/att_con")) {
        return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/login?service=oauth`, 302, [
          ["set-cookie", "__Secure-fxz_enterprise_c=fxz_c1; Path=/; Secure; HttpOnly"],
        ]);
      }
      if (method === "GET" && url.pathname === "/authserver/login") {
        return htmlResp(
          `<form id="pwdFromId"><input name="execution" value="ex_c"/><input id="pwdEncryptSalt" value="${SYNTHETIC_SALT}"/></form>`,
        );
      }
      if (method === "POST" && url.pathname === "/authserver/login") {
        return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize?client_id=1#frag`, 302, [
          ["set-cookie", `${CAS_TGC_COOKIE}=${SYNTHETIC_TGC_NEW}; Path=/authserver; Secure; HttpOnly`],
        ]);
      }
      if (method === "GET" && url.pathname === "/authserver/oauth2.0/authorize") {
        return htmlResp(CONSENT_HTML);
      }
      if (method === "POST" && url.pathname === "/authserver/oauth2.0/confirm") {
        consentPost = {
          url: urlStr,
          origin: headers.get("origin"),
          referer: headers.get("referer"),
          contentType: headers.get("content-type"),
          cookie: headers.get("cookie") || "",
          params: Object.fromEntries(new URLSearchParams(init.body).entries()),
        };
        return redirectResp(`${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/callback/xmu?code=ok`, 302);
      }
      if (url.pathname.endsWith("/oauth/callback/xmu")) {
        fxzCallbackHeaders = {
          origin: headers.get("origin"),
          referer: headers.get("referer"),
          cookie: headers.get("cookie") || "",
        };
        return redirectResp(
          `http://127.0.0.1:18530/api/desktop/auth/enterprise/oauth/relay?completion=${SYNTHETIC_COMPLETION}&state=${attemptState}`,
          302,
        );
      }
      if (method === "POST" && url.pathname.endsWith("/relay-resume")) {
        return jsonResp({
          code: "200",
          data: { accessToken: "tok_syn_con", macKey: "mac_syn_con", uid: "u_con" },
        });
      }
      throw new Error(`Unexpected call: ${method} ${urlStr}`);
    };

    const client = createXxzClient({ fetchImpl });
    const res = await client.loginWithCas({ casStudentId: SYNTHETIC_SID, casPassword: SYNTHETIC_PWD });
    assert.equal(res.status, "OK");
    assert.equal(res.account.accessToken, "tok_syn_con");
    assert.equal(res[CAS_TGC_FIELD], SYNTHETIC_TGC_NEW);

    assert.ok(consentPost);
    assert.equal(consentPost.origin, DEFAULT_CAS_ORIGIN);
    assert.equal(consentPost.referer, `${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize?client_id=1`);
    assert.equal(consentPost.contentType, "application/x-www-form-urlencoded");
    assert.ok(consentPost.cookie.includes(`${CAS_TGC_COOKIE}=${SYNTHETIC_TGC_NEW}`));
    assert.deepEqual(consentPost.params, {
      user_oauth_approval: "true",
      _csrf: 'tok&quot;val&1',
      client_secret_like: "SECRET_HIDDEN_VAL_888",
      "scope.profile": "true",
      authorize: "yes",
    });

    // One-shot Origin/Referer must NOT leak onto fxz callback.
    assert.equal(fxzCallbackHeaders.origin, null);
    assert.equal(fxzCallbackHeaders.referer, null);
    assert.ok(fxzCallbackHeaders.cookie.includes("__Secure-fxz_enterprise_c=fxz_c1"));
  });

  it("(a2) falls back to same-origin approval <a> link only when no POST form exists", () => {
    const html = `
      <a href="/authserver/logout">退出</a>
      <a href="/authserver/oauth2.0/cancel">取消</a>
      <a href="https://evil.invalid/confirm">同意</a>
      <a href="/authserver/oauth2.0/callbackAuthorize?ticket=t1">同意并继续</a>`;
    const action = extractOAuthConsentAction(
      html,
      `${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize`,
      DEFAULT_CAS_ORIGIN,
    );
    assert.equal(action.kind, "get");
    assert.equal(action.url.href, `${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/callbackAuthorize?ticket=t1`);
  });

  it("(b) refuses cross-origin <form action> and never sends POST", async () => {
    let evilHit = false;
    let cancelled = false;
    const warns = [];
    const evilHtml = `
      <form method="post" action="https://evil.invalid/steal?token=SECRET_EVIL_QS">
        <input type="hidden" name="user_oauth_approval" value="true" />
        <button type="submit">同意</button>
      </form>`;

    const fetchImpl = async (urlStr, init = {}) => {
      const url = new URL(urlStr);
      const method = (init.method || "GET").toUpperCase();
      if (url.hostname === "evil.invalid") {
        evilHit = true;
        return htmlResp("bad");
      }
      if (method === "POST" && url.pathname.endsWith("/enterprise/desktop/attempts")) {
        return jsonResp({
          code: "200",
          data: {
            attemptId: "att_x",
            attemptToken: "at_x",
            authorizeUrl: `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/att_x`,
          },
        });
      }
      if (url.pathname.endsWith("/oauth/start/att_x")) {
        return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize`, 302);
      }
      if (method === "GET" && url.pathname === "/authserver/oauth2.0/authorize") {
        return htmlResp(evilHtml);
      }
      if (method === "POST" && url.pathname.endsWith("/cancel")) {
        cancelled = true;
        return jsonResp({ code: "200", data: { cancelled: true } });
      }
      throw new Error(`Unexpected call: ${method} ${urlStr}`);
    };

    const logger = createLogger("warn", { write: (_l, line) => warns.push(line) });
    const client = createXxzClient({ fetchImpl, logger });
    const res = await client.loginWithCas({ [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD });
    assert.equal(res.status, "ERROR");
    assert.equal(evilHit, false);
    assert.equal(cancelled, true);
    const joined = warns.join("\n");
    assert.equal(joined.includes("SECRET_EVIL_QS"), false);
    assert.ok(joined.includes("cross-origin"));
  });

  it("(c) submits consent at most once (no loop) and formSummary never includes field values or query strings", async () => {
    let consentPosts = 0;
    const warns = [];

    const fetchImpl = async (urlStr, init = {}) => {
      const url = new URL(urlStr);
      const method = (init.method || "GET").toUpperCase();
      if (method === "POST" && url.pathname.endsWith("/enterprise/desktop/attempts")) {
        return jsonResp({
          code: "200",
          data: {
            attemptId: "att_loop",
            attemptToken: "at_loop",
            authorizeUrl: `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/att_loop`,
          },
        });
      }
      if (url.pathname.endsWith("/oauth/start/att_loop")) {
        return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize?q=SECRET_QUERY_1`, 302);
      }
      if (method === "GET" && url.pathname === "/authserver/oauth2.0/authorize") {
        return htmlResp(CONSENT_HTML);
      }
      if (method === "POST" && url.pathname === "/authserver/oauth2.0/confirm") {
        consentPosts += 1;
        // Return consent page again to simulate stuck/looping consent.
        return htmlResp(CONSENT_HTML);
      }
      if (method === "POST" && url.pathname.endsWith("/cancel")) {
        return jsonResp({ code: "200", data: { cancelled: true } });
      }
      throw new Error(`Unexpected call: ${method} ${urlStr}`);
    };

    const logger = createLogger("warn", { write: (_l, line) => warns.push(line) });
    const client = createXxzClient({ fetchImpl, logger });
    const res = await client.loginWithCas({ [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD });
    assert.equal(res.status, "ERROR");
    assert.equal(consentPosts, 1);

    const joined = warns.join("\n");
    assert.ok(joined.includes("already_submitted"));
    assert.ok(joined.includes("user_oauth_approval:hidden"));
    assert.ok(joined.includes("authorize:button-submit"));
    assert.equal(joined.includes("SECRET_HIDDEN_VAL_888"), false);
    assert.equal(joined.includes("SECRET_DENY_VAL_999"), false);
    assert.equal(joined.includes("SECRET_QS_777"), false);
    assert.equal(joined.includes("SECRET_QUERY_1"), false);

    // Direct helper check.
    const { forms } = summarizeConsentForms(CONSENT_HTML, `${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize?x=SECRET_QUERY_1`);
    assert.equal(forms.length, 2);
    assert.equal(forms[1].actionPath, "/authserver/oauth2.0/confirm");
    assert.equal(forms[1].method, "POST");
    assert.equal(JSON.stringify(forms).includes("SECRET_"), false);
  });

  it("(d) never submits consent when CAPTCHA/MFA is detected", async () => {
    let posted = false;
    const captchaConsentHtml = `${CONSENT_HTML}<img src="/authserver/getCaptcha.htl?r=1" />`;
    const fetchImpl = async (urlStr, init = {}) => {
      const url = new URL(urlStr);
      const method = (init.method || "GET").toUpperCase();
      if (method === "POST" && url.pathname.endsWith("/enterprise/desktop/attempts")) {
        return jsonResp({
          code: "200",
          data: {
            attemptId: "att_cm",
            attemptToken: "at_cm",
            authorizeUrl: `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/att_cm`,
          },
        });
      }
      if (url.pathname.endsWith("/oauth/start/att_cm")) {
        return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize`, 302);
      }
      if (method === "GET" && url.pathname === "/authserver/oauth2.0/authorize") {
        return htmlResp(captchaConsentHtml);
      }
      if (method === "POST" && url.hostname === "ids.xmu.edu.cn") {
        posted = true;
        return htmlResp("should not happen");
      }
      if (method === "POST" && url.pathname.endsWith("/cancel")) {
        return jsonResp({ code: "200", data: { cancelled: true } });
      }
      throw new Error(`Unexpected call: ${method} ${urlStr}`);
    };

    const client = createXxzClient({ fetchImpl });
    const res = await client.loginWithCas({ [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD });
    assert.equal(res.status, "CAPTCHA_REQUIRED");
    assert.equal(posted, false);
  });

  it("(e) skips consent submission when autoApproveConsent is false", async () => {
    let posted = false;
    const fetchImpl = async (urlStr, init = {}) => {
      const url = new URL(urlStr);
      const method = (init.method || "GET").toUpperCase();
      if (method === "POST" && url.pathname.endsWith("/enterprise/desktop/attempts")) {
        return jsonResp({
          code: "200",
          data: {
            attemptId: "att_off",
            attemptToken: "at_off",
            authorizeUrl: `${DEFAULT_FXZ_ORIGIN}/uni-interface-service/assistant/auth/enterprise/oauth/start/att_off`,
          },
        });
      }
      if (url.pathname.endsWith("/oauth/start/att_off")) {
        return redirectResp(`${DEFAULT_CAS_ORIGIN}/authserver/oauth2.0/authorize`, 302);
      }
      if (method === "GET" && url.pathname === "/authserver/oauth2.0/authorize") {
        return htmlResp(CONSENT_HTML);
      }
      if (method === "POST" && url.hostname === "ids.xmu.edu.cn") {
        posted = true;
        return htmlResp("should not happen");
      }
      if (method === "POST" && url.pathname.endsWith("/cancel")) {
        return jsonResp({ code: "200", data: { cancelled: true } });
      }
      throw new Error(`Unexpected call: ${method} ${urlStr}`);
    };

    const client = createXxzClient({ fetchImpl });
    const res = await client.loginWithCas({
      [CAS_TGC_FIELD]: SYNTHETIC_TGC_OLD,
      autoApproveConsent: false,
    });
    assert.equal(res.status, "ERROR");
    assert.equal(posted, false);
  });
});
