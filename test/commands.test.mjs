// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createCommandHandler } from "../src/commands.mjs";
import { CAS_TGC_FIELD } from "../src/xiaxiaozhi/cas.mjs";

const SYNTH_CMCC_PHONE = ["138", "0000", "0001"].join("");
const SYNTH_UNICOM_PHONE = ["186", "0000", "0002"].join("");

function createMemoryStore() {
  const accounts = new Map();
  const audits = new Map();
  return {
    accounts,
    audits,
    async getAccount(qq) {
      return accounts.get(qq) ?? null;
    },
    async saveAccount(qq, record) {
      accounts.set(qq, structuredClone(record));
    },
    async deleteAccount(qq) {
      return accounts.delete(qq);
    },
    async listAccounts() {
      return [...accounts.values()];
    },
    async setAutoCheckin(qq, enabled) {
      const acc = accounts.get(qq);
      if (!acc) return null;
      acc.autoCheckin = Boolean(enabled);
      return structuredClone(acc);
    },
    async clearCasCredentials(qq) {
      const acc = accounts.get(qq);
      if (!acc) return null;
      delete acc.casStudentId;
      delete acc.casPassword;
      delete acc[CAS_TGC_FIELD];
      return structuredClone(acc);
    },
    async recordCheckinAudit(dateStr, entry) {
      const list = audits.get(dateStr) ?? [];
      list.push(entry);
      audits.set(dateStr, list);
    },
    async getCheckinAudit(dateStr) {
      return audits.get(dateStr) ?? [];
    },
  };
}

function createCaptureLogger() {
  const logs = [];
  const rec = (level) => (msg, meta) => logs.push({ level, msg, meta });
  return {
    logs,
    logger: {
      info: rec("info"),
      warn: rec("warn"),
      error: rec("error"),
      debug: rec("debug"),
    },
  };
}

function mockMaskQq(qq) {
  const s = String(qq);
  if (s.length <= 2) return "*".repeat(s.length);
  return `${s[0]}***${s[s.length - 1]}`;
}

function makeHarness(overrides = {}) {
  let clock = overrides.nowMs ?? Date.parse("2026-12-18T00:30:00.000Z");
  const store = overrides.store ?? createMemoryStore();
  const { logs, logger } = createCaptureLogger();
  const calls = [];
  const client = {
    async sendSmsCode(phone) {
      calls.push({ fn: "sendSmsCode", phone });
      if (phone === SYNTH_UNICOM_PHONE) {
        return { ok: false, code: "40109", message: "非移动号码", isNonCmcc: true };
      }
      return { ok: true, code: "200", message: "ok", isNonCmcc: false };
    },
    async loginBySms(phone, code) {
      calls.push({ fn: "loginBySms", phone, code });
      if (code !== "654321") {
        return { ok: false, code: "400", message: "验证码错误" };
      }
      return {
        ok: true,
        code: "200",
        message: "ok",
        account: {
          accessToken: "tok_synthetic_access_1",
          macKey: "key_synthetic_mac_1",
          refreshToken: "tok_synthetic_refresh_1",
          expiresAt: clock + 72 * 3_600_000,
          tenantId: "10",
          uid: "uid_synthetic_1",
          phone, // intentionally included by mock to verify handler strips it
        },
      };
    },
    async startEnterpriseSso(tenantId) {
      calls.push({ fn: "startEnterpriseSso", tenantId });
      return {
        ok: true,
        code: "200",
        message: "ok",
        attempt: {
          attemptId: "att_1",
          attemptToken: "tok_synthetic_att",
          verifier: "ver_synthetic",
          state: "state_synthetic_1",
          authorizeUrl: "https://fxz.cmfj-ai.com/oauth/start/att_1",
          expiresAt: clock + 300_000,
          callbackMode: "CLOUD_HTTPS",
        },
      };
    },
    async pollEnterpriseSso(attempt, opts) {
      calls.push({ fn: "pollEnterpriseSso", attemptId: attempt.attemptId, state: attempt.state, opts });
      return {
        status: "LOGIN_SUCCEEDED",
        code: "200",
        account: {
          accessToken: "tok_synthetic_sso_access",
          macKey: "key_synthetic_sso_mac",
          tenantId: "10",
          uid: "uid_synthetic_sso",
        },
      };
    },
    async startPhoneQr(attempt) {
      calls.push({ fn: "startPhoneQr", attemptId: attempt.attemptId, state: attempt.state });
      return {
        ok: true,
        code: "200",
        message: "ok",
        qr: {
          scene: "scene_synthetic_1",
          pollToken: "tok_synthetic_qr_poll_1",
          qrCodeBase64: "data:image/png;base64,iVBORw0KGgo=",
          mimeType: "image/png",
          status: "WAITING",
          expiresAt: clock + 120_000,
        },
      };
    },
    async refreshPhoneQr(attempt, qrSession) {
      calls.push({ fn: "refreshPhoneQr", attemptId: attempt.attemptId, prevScene: qrSession.scene });
      return {
        ok: true,
        code: "200",
        message: "ok",
        qr: {
          scene: "scene_synthetic_2",
          pollToken: "tok_synthetic_qr_poll_2",
          qrCodeBase64: "AAAA",
          mimeType: "image/png",
          status: "WAITING",
          expiresAt: clock + 180_000,
        },
      };
    },
    async getWechatQrStatus(qrSession) {
      calls.push({ fn: "getWechatQrStatus", scene: qrSession.scene });
      return { ok: true, code: "200", status: "CONFIRMED", expiresAt: clock + 180_000 };
    },
    async bindPhoneQr(attempt, qrSession) {
      calls.push({ fn: "bindPhoneQr", attemptId: attempt.attemptId, scene: qrSession.scene, state: attempt.state });
      return {
        ok: true,
        code: "200",
        status: "LOGIN_SUCCEEDED",
        consumeRequestId: "req_synthetic_1",
        account: {
          accessToken: "tok_synthetic_qr_access",
          macKey: "key_synthetic_qr_mac",
          tenantId: "10",
          uid: "uid_synthetic_qr",
        },
      };
    },
    async sendBindSms(attempt, phone) {
      calls.push({ fn: "sendBindSms", attemptId: attempt.attemptId, phone });
      if (phone === SYNTH_UNICOM_PHONE) {
        return { ok: false, code: "40109", isNonCmcc: true, message: "非移动号码请微信扫码绑定。" };
      }
      return { ok: true, code: "200", isNonCmcc: false, message: "ok" };
    },
    async bindPhoneSms(attempt, phone, code) {
      calls.push({ fn: "bindPhoneSms", attemptId: attempt.attemptId, phone, code, state: attempt.state });
      if (code !== "654321") {
        return { ok: false, code: "400", status: "FAILED", message: "验证码错误" };
      }
      return {
        ok: true,
        code: "200",
        status: "LOGIN_SUCCEEDED",
        account: {
          accessToken: "tok_synthetic_bind_sms_access",
          macKey: "key_synthetic_bind_sms_mac",
          tenantId: "10",
          uid: "uid_synthetic_bind_sms",
          phone,
        },
      };
    },
    async cancelEnterpriseSso(attempt) {
      calls.push({ fn: "cancelEnterpriseSso", attemptId: attempt.attemptId });
      return { ok: true };
    },
    async loginWithCas(opts) {
      calls.push({ fn: "loginWithCas", ...opts });
      return {
        status: "OK",
        account: {
          accessToken: "tok_synthetic_cas_access",
          macKey: "key_synthetic_cas_mac",
          tenantId: "10",
          uid: "uid_synthetic_cas",
        },
        [CAS_TGC_FIELD]: "tok_synthetic_tgc_1",
        message: "ok",
      };
    },
    async getActivitySummary(account) {
      calls.push({ fn: "getActivitySummary", qq: account.qq });
      return {
        ok: true,
        code: "200",
        summary: { balance: 120, totalReceived: 200, totalConsumed: 80 },
        eligibility: { dailyGift: { canReceive: true, amount: 10 } },
        tokenAccount: { tokenUsedMonthly: 1000, tokenLimitMonthly: 50000, quotaDisplayUnit: "tokens" },
        hangyanBalance: { balance: 0 },
      };
    },
    async getHangyanToken() {
      calls.push({ fn: "getHangyanToken" });
      return {
        ok: true,
        code: "200",
        token: "tok_synthetic_hangyan_personal",
        baseUrl: "https://ai.soho.komect.com/ai/llm/gw/v1",
      };
    },
    ...(overrides.client ?? {}),
  };

  const runCheckinForAccount =
    overrides.runCheckinForAccount ??
    (async ({ account }) => {
      calls.push({ fn: "runCheckinForAccount", qq: account.qq });
      return { qqMasked: mockMaskQq(account.qq), status: "claimed", credit: 10, message: "每日礼" };
    });

  const handler = createCommandHandler({
    config: {
      commandPrefix: "/",
      xxzTenantId: "10",
      allowedGroupIds: overrides.allowedGroupIds ?? new Set(),
      ...(overrides.config ?? {}),
    },
    store,
    client,
    logger,
    now: () => clock,
    maskQq: mockMaskQq,
    shanghaiDateKey: () => "2026-12-18",
    runCheckinForAccount,
    formatCheckinReport: (dateStr, entries) =>
      `REPORT ${dateStr}: ${entries.map((e) => `${e.qqMasked}=${e.status}`).join(", ") || "empty"}`,
  });

  async function send(msg) {
    const replies = [];
    await handler({
      ...msg,
      reply: async (text) => replies.push(text),
    });
    return replies;
  }

  return {
    store,
    logs,
    calls,
    send,
    advance(ms) {
      clock += ms;
    },
  };
}

describe("createCommandHandler (group chat)", () => {
  it("redirects sensitive subcommands to DM without logging arguments", async () => {
    const h = makeHarness();
    const sensitive = [
      "/xxz",
      `/xxz sms ${SYNTH_CMCC_PHONE}`,
      "/xxz code 654321",
      "/xxz login",
      "/xxz sso",
      "/xxz status",
      "/xxz on",
      "/xxz off",
      "/xxz logout",
      "/xxz hangyan",
    ];

    for (const raw of sensitive) {
      const replies = await h.send({
        messageType: "group",
        userId: "10001",
        groupId: "20001",
        rawMessage: raw,
      });
      assert.equal(replies.length, 1, `expected reply for ${raw}`);
      assert.match(replies[0], /私聊/);
    }

    assert.equal(h.calls.length, 0);
    const serialized = JSON.stringify(h.logs);
    assert.equal(serialized.includes(SYNTH_CMCC_PHONE), false);
    assert.equal(serialized.includes("654321"), false);
  });

  it("returns masked report for checkin/report and respects allowedGroupIds and CQ stripping", async () => {
    const h = makeHarness({ allowedGroupIds: new Set(["20001"]) });
    await h.store.recordCheckinAudit("2026-12-18", {
      date: "2026-12-18",
      qqMasked: "1***1",
      status: "claimed",
      credit: 10,
      at: "2026-12-18T00:10:00Z",
    });

    // Ignored group
    const ignored = await h.send({
      messageType: "group",
      userId: "10001",
      groupId: "29999",
      rawMessage: "/xxz report",
    });
    assert.deepEqual(ignored, []);

    // Allowed group with CQ code prefix
    const allowed = await h.send({
      messageType: "group",
      userId: "10001",
      groupId: "20001",
      rawMessage: "[CQ:at,qq=10099] /xxz checkin",
    });
    assert.equal(allowed.length, 1);
    assert.equal(allowed[0], "REPORT 2026-12-18: 1***1=claimed");

    // Chinese alias is not accepted
    const cn = await h.send({
      messageType: "group",
      userId: "10001",
      groupId: "20001",
      rawMessage: "/xxz 签到",
    });
    assert.equal(cn.length, 1);
    assert.match(cn[0], /不支持/);
  });
});

describe("createCommandHandler (private chat)", () => {
  it("completes SMS + code flow, rejects non-CMCC 40109, never persists phone, clears pending memory", async () => {
    const h = makeHarness();

    // Non-CMCC 40109
    const nonCmcc = await h.send({
      messageType: "private",
      userId: "10001",
      rawMessage: `/xxz sms ${SYNTH_UNICOM_PHONE}`,
    });
    assert.match(nonCmcc[0], /40109/);
    assert.match(nonCmcc[0], /中国移动/);

    // Invalid phone
    const bad = await h.send({
      messageType: "private",
      userId: "10001",
      rawMessage: "/xxz sms 12345",
    });
    assert.match(bad[0], /11 位/);

    // Valid CMCC SMS
    const sent = await h.send({
      messageType: "private",
      userId: "10001",
      rawMessage: `/xxz sms ${SYNTH_CMCC_PHONE}`,
    });
    assert.match(sent[0], /验证码已发送/);

    // Wrong code
    const wrong = await h.send({
      messageType: "private",
      userId: "10001",
      rawMessage: "/xxz code 111111",
    });
    assert.match(wrong[0], /失败/);

    // Correct code
    const ok = await h.send({
      messageType: "private",
      userId: "10001",
      rawMessage: "/xxz code 654321",
    });
    assert.match(ok[0], /登录成功/);

    const saved = await h.store.getAccount("10001");
    assert.ok(saved);
    assert.equal(saved.accessToken, "tok_synthetic_access_1");
    assert.equal(saved.macKey, "key_synthetic_mac_1");
    assert.equal("phone" in saved, false);
    assert.equal(JSON.stringify(saved).includes(SYNTH_CMCC_PHONE), false);
    assert.equal(saved.autoCheckin, true);

    // Pending phone was cleared; reusing code fails without calling loginBySms
    const prevCalls = h.calls.length;
    const reuse = await h.send({
      messageType: "private",
      userId: "10001",
      rawMessage: "/xxz code 654321",
    });
    assert.match(reuse[0], /先发送/);
    assert.equal(h.calls.length, prevCalls);

    // Phone and code never logged
    const serialized = JSON.stringify(h.logs);
    assert.equal(serialized.includes(SYNTH_CMCC_PHONE), false);
    assert.equal(serialized.includes("654321"), false);
  });

  it("handles SSO start, cancel, done, NEED_PHONE, status, toggle, checkin, hangyan, and logout", async () => {
    let pollMode = "need_phone";
    const h = makeHarness({
      client: {
        async pollEnterpriseSso(attempt) {
          h.calls.push({ fn: "pollEnterpriseSso", attemptId: attempt.attemptId });
          if (pollMode === "need_phone") {
            return { status: "NEED_PHONE", needPhone: true };
          }
          return {
            status: "LOGIN_SUCCEEDED",
            account: {
              accessToken: "tok_synthetic_sso",
              macKey: "key_synthetic_sso",
              tenantId: "10",
            },
          };
        },
      },
    });

    // Start + cancel
    const start1 = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz login" });
    assert.match(start1[0], /https:\/\/fxz\.cmfj-ai\.com\/oauth\/start\/att_1/);
    const cancel1 = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz sso cancel" });
    assert.match(cancel1[0], /已取消/);
    assert.ok(h.calls.some((c) => c.fn === "cancelEnterpriseSso"));

    // Start + NEED_PHONE + LOGIN_SUCCEEDED
    await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz sso" });
    const need = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz sso done" });
    assert.match(need[0], /微信扫码绑定/);

    pollMode = "ok";
    const done = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz sso done" });
    assert.match(done[0], /SSO 登录成功/);

    // Status
    const status = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz" });
    assert.match(status[0], /厦小智（fxz\.cmfj-ai\.com）/);
    assert.match(status[0], /120/);

    // Toggle off / on
    const off = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz off" });
    assert.match(off[0], /关闭/);
    assert.equal((await h.store.getAccount("10002")).autoCheckin, false);

    const on = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz on" });
    assert.match(on[0], /开启/);
    assert.equal((await h.store.getAccount("10002")).autoCheckin, true);

    // Self checkin
    const chk = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz checkin" });
    assert.match(chk[0], /签到成功/);
    assert.match(chk[0], /\+10/);

    // Hangyan direct note
    const hy = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz hangyan" });
    assert.match(hy[0], /https:\/\/ai\.soho\.komect\.com\/ai\/llm\/gw\/v1/);
    assert.match(hy[0], /tok_synthetic_hangyan_personal/);
    assert.match(hy[0], /不经过 VPS 代理/);

    // Logout
    const out = await h.send({ messageType: "private", userId: "10002", rawMessage: "/xxz logout" });
    assert.match(out[0], /已删除/);
    assert.equal(await h.store.getAccount("10002"), null);
  });

  it("expires pending SMS after 5 minutes and rejects uppercase/Chinese subcommands", async () => {
    const h = makeHarness();
    await h.send({
      messageType: "private",
      userId: "10003",
      rawMessage: `/xxz sms ${SYNTH_CMCC_PHONE}`,
    });
    h.advance(5 * 60_000 + 1);
    const expired = await h.send({
      messageType: "private",
      userId: "10003",
      rawMessage: "/xxz code 654321",
    });
    assert.match(expired[0], /过期|先发送/);

    const upper = await h.send({
      messageType: "private",
      userId: "10003",
      rawMessage: "/xxz HELP",
    });
    assert.match(upper[0], /不支持/);
  });

  it("parses completion URL/token on /xxz sso done without echoing or logging it", async () => {
    const h = makeHarness({
      client: {
        async pollEnterpriseSso(attempt, opts) {
          h.calls.push({ fn: "pollEnterpriseSso", state: attempt.state, opts });
          if (opts?.completion === "tok_synthetic_comp_final") {
            return {
              status: "LOGIN_SUCCEEDED",
              account: {
                accessToken: "tok_synthetic_sso_comp",
                macKey: "key_synthetic_sso_comp",
                tenantId: "10",
              },
            };
          }
          return { status: "NEED_PHONE", needPhone: true };
        },
      },
    });

    await h.send({ messageType: "private", userId: "10004", rawMessage: "/xxz sso" });

    // URL missing completion param -> rejected without calling poll or echoing URL
    const badUrl = "http://127.0.0.1:18530/relay?state=secret_state_no_comp";
    const rBad = await h.send({
      messageType: "private",
      userId: "10004",
      rawMessage: `/xxz sso done ${badUrl}`,
    });
    assert.match(rBad[0], /completion/);
    assert.equal(rBad[0].includes("secret_state_no_comp"), false);
    assert.equal(h.calls.filter((c) => c.fn === "pollEnterpriseSso").length, 0);

    // CQ-escaped URL with &amp;completion=... -> NEED_PHONE prompts qr/sms
    const escapedUrl =
      "http://127.0.0.1:18530/relay?state=st1&amp;completion=tok_synthetic_comp_1";
    const rEsc = await h.send({
      messageType: "private",
      userId: "10004",
      rawMessage: `/xxz sso done ${escapedUrl}`,
    });
    assert.match(rEsc[0], /\/xxz sso qr/);
    assert.match(rEsc[0], /\/xxz sso sms/);
    assert.equal(rEsc[0].includes("tok_synthetic_comp_1"), false);
    const call1 = h.calls.find((c) => c.fn === "pollEnterpriseSso");
    assert.equal(call1.state, "state_synthetic_1");
    assert.deepEqual(call1.opts, { completion: "tok_synthetic_comp_1" });

    // Bare completion token succeeds and saves account
    const rFinal = await h.send({
      messageType: "private",
      userId: "10004",
      rawMessage: "/xxz sso done tok_synthetic_comp_final",
    });
    assert.match(rFinal[0], /SSO 登录成功/);
    assert.equal(rFinal[0].includes("tok_synthetic_comp_final"), false);
    assert.ok(await h.store.getAccount("10004"));

    const serialized = JSON.stringify(h.logs);
    assert.equal(serialized.includes("tok_synthetic_comp_1"), false);
    assert.equal(serialized.includes("tok_synthetic_comp_final"), false);
    assert.equal(serialized.includes("secret_state_no_comp"), false);
  });

  it("completes SSO WeChat QR flow (qr, refresh, status waits, bind) without leaking pollToken", async () => {
    let qrState = "WAITING";
    const h = makeHarness({
      client: {
        async getWechatQrStatus(qrSession) {
          h.calls.push({ fn: "getWechatQrStatus", scene: qrSession.scene });
          return { ok: true, code: "200", status: qrState };
        },
      },
    });

    await h.send({ messageType: "private", userId: "10005", rawMessage: "/xxz login" });

    // Start QR (strips data:image/png;base64, prefix)
    const rQr = await h.send({ messageType: "private", userId: "10005", rawMessage: "/xxz sso qr" });
    assert.match(rQr[0], /\[CQ:image,file=base64:\/\/iVBORw0KGgo=\]/);
    assert.equal(rQr[0].includes("tok_synthetic_qr_poll_1"), false);

    // Waiting & scanned & expired do not call bindPhoneQr
    const rWait = await h.send({ messageType: "private", userId: "10005", rawMessage: "/xxz sso bind" });
    assert.match(rWait[0], /尚未检测到/);
    qrState = "SCANNED";
    const rScan = await h.send({ messageType: "private", userId: "10005", rawMessage: "/xxz sso bind" });
    assert.match(rScan[0], /确认授权/);
    qrState = "EXPIRED";
    const rExp = await h.send({ messageType: "private", userId: "10005", rawMessage: "/xxz sso bind" });
    assert.match(rExp[0], /refresh/);
    assert.equal(h.calls.filter((c) => c.fn === "bindPhoneQr").length, 0);

    // Refresh updates session and emits new QR CQ image
    const rRef = await h.send({ messageType: "private", userId: "10005", rawMessage: "/xxz sso refresh" });
    assert.match(rRef[0], /\[CQ:image,file=base64:\/\/AAAA\]/);
    assert.equal(rRef[0].includes("tok_synthetic_qr_poll_2"), false);

    // Confirmed triggers bindPhoneQr with refreshed scene and preserves state
    qrState = "CONFIRMED";
    const rBind = await h.send({ messageType: "private", userId: "10005", rawMessage: "/xxz sso bind" });
    assert.match(rBind[0], /微信扫码绑定并登录成功/);
    const bindCall = h.calls.find((c) => c.fn === "bindPhoneQr");
    assert.equal(bindCall.scene, "scene_synthetic_2");
    assert.equal(bindCall.state, "state_synthetic_1");

    const saved = await h.store.getAccount("10005");
    assert.equal(saved.accessToken, "tok_synthetic_qr_access");
    assert.equal(JSON.stringify(saved).includes("tok_synthetic_qr_poll"), false);

    // Pending attempt cleared after completion
    const rAfter = await h.send({ messageType: "private", userId: "10005", rawMessage: "/xxz sso done" });
    assert.match(rAfter[0], /没有有效/);

    const serialized = JSON.stringify(h.logs);
    assert.equal(serialized.includes("tok_synthetic_qr_poll_1"), false);
    assert.equal(serialized.includes("tok_synthetic_qr_poll_2"), false);
  });

  it("completes SSO SMS bind fallback, rejects non-CMCC to qr, never persists or logs phone/code", async () => {
    const h = makeHarness();
    await h.send({ messageType: "private", userId: "10006", rawMessage: "/xxz sso" });

    // Non-CMCC 40109 guides to /xxz sso qr
    const rNon = await h.send({
      messageType: "private",
      userId: "10006",
      rawMessage: `/xxz sso sms ${SYNTH_UNICOM_PHONE}`,
    });
    assert.match(rNon[0], /40109/);
    assert.match(rNon[0], /\/xxz sso qr/);
    assert.equal(rNon[0].includes(SYNTH_UNICOM_PHONE), false);

    // Valid CMCC SMS
    const rSms = await h.send({
      messageType: "private",
      userId: "10006",
      rawMessage: `/xxz sso sms ${SYNTH_CMCC_PHONE}`,
    });
    assert.match(rSms[0], /绑定验证码已发送/);
    assert.equal(rSms[0].includes(SYNTH_CMCC_PHONE), false);

    // Wrong code then right code
    const rWrong = await h.send({ messageType: "private", userId: "10006", rawMessage: "/xxz sso code 111111" });
    assert.match(rWrong[0], /失败/);

    const rOk = await h.send({ messageType: "private", userId: "10006", rawMessage: "/xxz sso code 654321" });
    assert.match(rOk[0], /手机号绑定并登录成功/);

    const saved = await h.store.getAccount("10006");
    assert.equal(saved.accessToken, "tok_synthetic_bind_sms_access");
    assert.equal("phone" in saved, false);
    assert.equal(JSON.stringify(saved).includes(SYNTH_CMCC_PHONE), false);

    // Pending attempt cleared
    const rReuse = await h.send({ messageType: "private", userId: "10006", rawMessage: "/xxz sso code 654321" });
    assert.match(rReuse[0], /没有有效/);

    // Uppercase/Chinese sub-actions rejected
    await h.send({ messageType: "private", userId: "10006", rawMessage: "/xxz sso" });
    const rUpper = await h.send({ messageType: "private", userId: "10006", rawMessage: "/xxz sso QR" });
    assert.match(rUpper[0], /小写/);
    const rCn = await h.send({ messageType: "private", userId: "10006", rawMessage: "/xxz sso 二维码" });
    assert.match(rCn[0], /小写/);

    const serialized = JSON.stringify(h.logs);
    assert.equal(serialized.includes(SYNTH_CMCC_PHONE), false);
    assert.equal(serialized.includes(SYNTH_UNICOM_PHONE), false);
    assert.equal(serialized.includes("654321"), false);
  });

  it("rejects all SSO subcommands in group chat without calling client or leaking arguments", async () => {
    const h = makeHarness();
    const msgs = [
      "/xxz sso done tok_synthetic_group_leak",
      "/xxz sso qr",
      "/xxz sso refresh",
      "/xxz sso bind",
      `/xxz sso sms ${SYNTH_CMCC_PHONE}`,
      "/xxz sso code 654321",
      "/xxz login done http://127.0.0.1:18530/relay?completion=tok_synthetic_group_url",
    ];
    for (const raw of msgs) {
      const replies = await h.send({
        messageType: "group",
        userId: "10007",
        groupId: "20001",
        rawMessage: raw,
      });
      assert.equal(replies.length, 1);
      assert.match(replies[0], /私聊/);
      assert.equal(replies[0].includes("tok_synthetic_group_leak"), false);
      assert.equal(replies[0].includes("tok_synthetic_group_url"), false);
      assert.equal(replies[0].includes(SYNTH_CMCC_PHONE), false);
      assert.equal(replies[0].includes("654321"), false);
    }
    assert.equal(h.calls.length, 0);
    const serialized = JSON.stringify(h.logs);
    assert.equal(serialized.includes("tok_synthetic_group_leak"), false);
    assert.equal(serialized.includes("tok_synthetic_group_url"), false);
    assert.equal(serialized.includes(SYNTH_CMCC_PHONE), false);
    assert.equal(serialized.includes("654321"), false);
  });

  it("rejects /xxz loginpwd and /xxz clearpwd in group chat without leaking password or studentId", async () => {
    const h = makeHarness();
    const sid = "SYN20260001";
    const pwd = "my secret  pass 42";

    const r1 = await h.send({
      messageType: "group",
      userId: "10008",
      groupId: "20001",
      rawMessage: `/xxz loginpwd ${sid} ${pwd}`,
    });
    assert.equal(r1.length, 1);
    assert.match(r1[0], /私聊/);
    assert.match(r1[0], /撤回/);
    assert.equal(r1[0].includes(sid), false);
    assert.equal(r1[0].includes(pwd), false);

    const r2 = await h.send({
      messageType: "group",
      userId: "10008",
      groupId: "20001",
      rawMessage: "/xxz clearpwd",
    });
    assert.equal(r2.length, 1);
    assert.match(r2[0], /私聊/);

    assert.equal(h.calls.length, 0);
    const serialized = JSON.stringify(h.logs);
    assert.equal(serialized.includes(sid), false);
    assert.equal(serialized.includes(pwd), false);
  });

  it("handles /xxz loginpwd usage, passwords with spaces, OK save, and /xxz clearpwd / logout", async () => {
    const h = makeHarness({ config: { casAllowKickout: false } });
    const sid = "SYN20260002";
    const pwd = "p@ss  with&space!&#91;";

    // No args -> usage
    const rUsage = await h.send({ messageType: "private", userId: "10009", rawMessage: "/xxz loginpwd" });
    assert.match(rUsage[0], /用法/);

    // Missing password / invalid studentId -> rejected
    const rNoPwd = await h.send({ messageType: "private", userId: "10009", rawMessage: `/xxz loginpwd ${sid}` });
    assert.match(rNoPwd[0], /无效/);
    assert.equal(rNoPwd[0].includes(sid), false);
    const rBadSid = await h.send({ messageType: "private", userId: "10009", rawMessage: "/xxz loginpwd 学号 abc" });
    assert.match(rBadSid[0], /无效/);
    assert.equal(h.calls.length, 0);

    // Valid with internal double space + CQ-escaped &amp; and literal &#91; (&amp;#91; must not double-unescape to [)
    const rOk = await h.send({
      messageType: "private",
      userId: "10009",
      rawMessage: `/xxz loginpwd ${sid} p@ss  with&amp;space!&amp;#91;`,
    });
    assert.match(rOk[0], /CAS 登录成功/);
    assert.match(rOk[0], /撤回/);
    assert.equal(rOk[0].includes(sid), false);
    assert.equal(rOk[0].includes(pwd), false);
    assert.equal(rOk[0].includes("tok_synthetic_tgc_1"), false);

    const casCall = h.calls.find((c) => c.fn === "loginWithCas");
    assert.equal(casCall.casStudentId, sid);
    assert.equal(casCall.casPassword, pwd);
    assert.equal(casCall.allowKickout, false);

    const saved = await h.store.getAccount("10009");
    assert.equal(saved.accessToken, "tok_synthetic_cas_access");
    assert.equal(saved.casStudentId, sid);
    assert.equal(saved.casPassword, pwd);
    assert.equal(saved[CAS_TGC_FIELD], "tok_synthetic_tgc_1");

    // clearpwd removes CAS creds while preserving session
    const rClear = await h.send({ messageType: "private", userId: "10009", rawMessage: "/xxz clearpwd" });
    assert.match(rClear[0], /已清除/);
    const afterClear = await h.store.getAccount("10009");
    assert.equal(afterClear.accessToken, "tok_synthetic_cas_access");
    assert.equal("casStudentId" in afterClear, false);
    assert.equal("casPassword" in afterClear, false);
    assert.equal(CAS_TGC_FIELD in afterClear, false);

    // Re-login then logout wipes everything
    await h.send({ messageType: "private", userId: "10009", rawMessage: `/xxz loginpwd ${sid} p@ss  with&amp;space!&amp;#91;` });
    const rOut = await h.send({ messageType: "private", userId: "10009", rawMessage: "/xxz logout" });
    assert.match(rOut[0], /已删除/);
    assert.equal(await h.store.getAccount("10009"), null);

    const serialized = JSON.stringify(h.logs);
    assert.equal(serialized.includes(sid), false);
    assert.equal(serialized.includes(pwd), false);
    assert.equal(serialized.includes("tok_synthetic_tgc_1"), false);
  });

  it("handles /xxz loginpwd NEED_PHONE auto-QR and merges encrypted CAS creds on /xxz sso bind", async () => {
    let qrFail = false;
    const sid = "SYN20260003";
    const pwd = "need phone pwd";
    const h = makeHarness({
      client: {
        async loginWithCas() {
          return {
            status: "NEED_PHONE",
            attempt: {
              attemptId: "att_cas_1",
              attemptToken: "tok_synthetic_cas_att",
              verifier: "ver_synthetic_cas",
              state: "state_synthetic_cas",
              authorizeUrl: "https://fxz.cmfj-ai.com/oauth/start/att_cas_1",
              expiresAt: Date.parse("2026-12-18T00:35:00.000Z"),
            },
            [CAS_TGC_FIELD]: "tok_synthetic_tgc_np",
          };
        },
        async startPhoneQr(attempt) {
          h.calls.push({ fn: "startPhoneQr", attemptId: attempt.attemptId });
          if (qrFail) return { ok: false, code: "500", message: "temp fail" };
          return {
            ok: true,
            code: "200",
            qr: {
              scene: "scene_cas_1",
              pollToken: "tok_synthetic_qr_cas_poll",
              qrCodeBase64: "iVBORw0KGgo=",
              mimeType: "image/png",
              status: "WAITING",
              expiresAt: Date.parse("2026-12-18T00:32:00.000Z"),
            },
          };
        },
      },
    });

    // Auto-sends QR image; nothing saved to store yet
    const rNeed = await h.send({
      messageType: "private",
      userId: "10010",
      rawMessage: `/xxz loginpwd ${sid} ${pwd}`,
    });
    assert.match(rNeed[0], /\[CQ:image,file=base64:\/\/iVBORw0KGgo=\]/);
    assert.match(rNeed[0], /\/xxz sso bind/);
    assert.equal(rNeed[0].includes(pwd), false);
    assert.equal(rNeed[0].includes("tok_synthetic_tgc_np"), false);
    assert.equal(rNeed[0].includes("tok_synthetic_qr_cas_poll"), false);
    assert.equal(await h.store.getAccount("10010"), null);

    // Complete bind -> merges CAS creds into saved account
    const rBind = await h.send({ messageType: "private", userId: "10010", rawMessage: "/xxz sso bind" });
    assert.match(rBind[0], /微信扫码绑定并登录成功/);
    const saved = await h.store.getAccount("10010");
    assert.equal(saved.accessToken, "tok_synthetic_qr_access");
    assert.equal(saved.casStudentId, sid);
    assert.equal(saved.casPassword, pwd);
    assert.equal(saved[CAS_TGC_FIELD], "tok_synthetic_tgc_np");

    // Pending attempt cleared
    const rAfter = await h.send({ messageType: "private", userId: "10010", rawMessage: "/xxz sso done" });
    assert.match(rAfter[0], /没有有效/);

    // Fallback when startPhoneQr fails
    qrFail = true;
    const rFallback = await h.send({
      messageType: "private",
      userId: "10011",
      rawMessage: `/xxz loginpwd ${sid} ${pwd}`,
    });
    assert.match(rFallback[0], /\/xxz sso qr/);
    assert.equal(rFallback[0].includes(pwd), false);
    assert.equal(await h.store.getAccount("10011"), null);

    const serialized = JSON.stringify(h.logs);
    assert.equal(serialized.includes(sid), false);
    assert.equal(serialized.includes(pwd), false);
    assert.equal(serialized.includes("tok_synthetic_tgc_np"), false);
    assert.equal(serialized.includes("tok_synthetic_qr_cas_poll"), false);
  });

  it("handles /xxz loginpwd CAPTCHA_REQUIRED and AUTH_FAILED without saving or echoing creds", async () => {
    const sid = "SYN20260004";
    const pwd = "wrong secret pwd";
    let mode = "CAPTCHA_REQUIRED";
    const h = makeHarness({
      client: {
        async loginWithCas() {
          if (mode === "CAPTCHA_REQUIRED") {
            return { status: "CAPTCHA_REQUIRED", message: "captcha needed" };
          }
          return { status: "AUTH_FAILED", message: `invalid for ${sid} / ${pwd}` };
        },
      },
    });

    const rCap = await h.send({
      messageType: "private",
      userId: "10012",
      rawMessage: `/xxz loginpwd ${sid} ${pwd}`,
    });
    assert.match(rCap[0], /验证码/);
    assert.match(rCap[0], /\/xxz sso/);
    assert.equal(await h.store.getAccount("10012"), null);

    mode = "AUTH_FAILED";
    const rFail = await h.send({
      messageType: "private",
      userId: "10012",
      rawMessage: `/xxz loginpwd ${sid} ${pwd}`,
    });
    assert.match(rFail[0], /失败/);
    assert.equal(rFail[0].includes(sid), false);
    assert.equal(rFail[0].includes(pwd), false);
    assert.equal(await h.store.getAccount("10012"), null);
  });
});
