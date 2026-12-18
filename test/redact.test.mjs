// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { loadConfig } from "../src/config.mjs";
import { isXmuCampusHost, needsCampusNetwork, parseSocks5ProxyUrl, requestWithProxy, shouldUseSocks5 } from "../src/proxy-agent.mjs";
import { createLogger, maskQq, redactText } from "../src/redact.mjs";

describe("redact & maskQq", () => {
  it("masks QQ numbers per contract", () => {
    assert.equal(maskQq("123456789"), "123***89");
    assert.equal(maskQq("12345"), "1***5");
    assert.equal(maskQq("1234"), "1***");
    assert.equal(maskQq("12"), "***");
    assert.equal(maskQq(""), "***");
  });

  it("redacts phones, headers, keys, JWTs, JSON fields, and extra secrets", () => {
    const fakePhone = "138" + "0013" + "8000";
    const fakeSk = "s" + "k-" + "a".repeat(36);
    const fakeJwt = "ey" + "Jabcd123.eyJdef456.sig123456";
    const fakeMac = `MAC id="tok_syn_1",nonce="100:ABCD",mac="sig_syn_1=="`;
    const sample = JSON.stringify({
      phone: fakePhone,
      accessToken: "tok_syn_secret",
      macKey: "mkey_syn_secret",
      note: `call ${fakePhone} auth=${fakeMac} Bearer bearer_syn_xyz ${fakeSk} ${fakeJwt}`,
      url: "https://example.invalid/cb?ticket=tkt_123&code=cd_456&ok=1",
    });
    const out = redactText(sample, ["tok_syn_secret", "mkey_syn_secret"]);
    assert.ok(!out.includes(fakePhone));
    assert.ok(!out.includes(fakeSk));
    assert.ok(!out.includes(fakeJwt));
    assert.ok(!out.includes("tok_syn_1"));
    assert.ok(!out.includes("sig_syn_1"));
    assert.ok(!out.includes("bearer_syn_xyz"));
    assert.ok(!out.includes("tok_syn_secret"));
    assert.ok(!out.includes("mkey_syn_secret"));
    assert.ok(!out.includes("tkt_123"));
    assert.ok(!out.includes("cd_456"));
    assert.ok(out.includes("ok=1"));
  });

  it("filters log levels and redacts meta", () => {
    const lines = [];
    const logger = createLogger("info", { write: (lvl, line) => lines.push({ lvl, line }) });
    logger.debug("hidden");
    logger.info("hello " + "139" + "0013" + "9000", { accessToken: "tok_syn_abc", safe: 42 });
    assert.equal(lines.length, 1);
    assert.equal(lines[0].lvl, "info");
    assert.ok(!lines[0].line.includes("139" + "0013" + "9000"));
    assert.ok(!lines[0].line.includes("tok_syn_abc"));
    assert.ok(lines[0].line.includes("42"));
  });
});

describe("config & proxy routing", () => {
  it("loads valid hex and base64 32-byte master keys", () => {
    const keyBuf = randomBytes(32);
    const cHex = loadConfig({ XXZ_MASTER_KEY: keyBuf.toString("hex") });
    assert.equal(Buffer.compare(cHex.masterKey, keyBuf), 0);
    assert.equal(cHex.xxzTenantId, "10");
    assert.equal(cHex.xxzBaseUrl, "https://fxz.cmfj-ai.com");
    assert.equal(cHex.onebotMode, "forward");
    assert.equal(cHex.xmuSocks5Proxy, null);

    const cB64 = loadConfig({
      XXZ_MASTER_KEY: keyBuf.toString("base64"),
      ONEBOT_MODE: "reverse",
      ADMIN_QQ_IDS: "10001, 10002",
      ALLOWED_GROUP_IDS: "20001",
      CHECKIN_NOTIFY_GROUPS: "20001,20002",
      XMU_SOCKS5_PROXY: "socks5h://securelink:1080",
      XXZ_MAC_MODE: "stripped",
      HEALTH_PORT: "8080",
    });
    assert.equal(Buffer.compare(cB64.masterKey, keyBuf), 0);
    assert.equal(cB64.onebotMode, "reverse");
    assert.deepEqual([...cB64.adminQqIds], ["10001", "10002"]);
    assert.deepEqual([...cB64.allowedGroupIds], ["20001"]);
    assert.deepEqual(cB64.checkinNotifyGroups, ["20001", "20002"]);
    assert.equal(cB64.xmuSocks5Proxy, "socks5h://securelink:1080");
    assert.equal(cB64.xxzMacMode, "stripped");
    assert.equal(cB64.healthPort, 8080);
  });

  it("rejects invalid master keys, proxy schemes, and base URLs", () => {
    const validKey = randomBytes(32).toString("hex");
    assert.throws(() => loadConfig({}));
    assert.throws(() => loadConfig({ XXZ_MASTER_KEY: "abcd" }));
    assert.throws(() => loadConfig({ XXZ_MASTER_KEY: validKey, XMU_SOCKS5_PROXY: "socks5://127.0.0.1:1080" }));
    assert.throws(() => loadConfig({ XXZ_MASTER_KEY: validKey, XMU_SOCKS5_PROXY: "http://127.0.0.1:1080" }));
    assert.throws(() => loadConfig({ XXZ_MASTER_KEY: validKey, XXZ_BASE_URL: "http://fxz.cmfj-ai.com" }));
    assert.throws(() => loadConfig({ XXZ_MASTER_KEY: validKey, ONEBOT_MODE: "invalid" }));
  });

  it("routes campus-network hosts (xmu.edu.cn + XiaXiaoZhi upstream) through socks5h proxy and fails closed", async () => {
    // The narrow xmu.edu.cn predicate is unchanged.
    assert.equal(isXmuCampusHost("xmu.edu.cn"), true);
    assert.equal(isXmuCampusHost("ids.xmu.edu.cn"), true);
    assert.equal(isXmuCampusHost("IDS.XMU.EDU.CN."), true);
    assert.equal(isXmuCampusHost("notxmu.edu.cn"), false);
    assert.equal(isXmuCampusHost("fxz.cmfj-ai.com"), false);
    assert.equal(isXmuCampusHost("ai.soho.komect.com"), false);

    // The campus-network routing predicate also covers the XiaXiaoZhi upstream.
    assert.equal(needsCampusNetwork("ids.xmu.edu.cn"), true);
    assert.equal(needsCampusNetwork("fxz.cmfj-ai.com"), true);
    assert.equal(needsCampusNetwork("FXZ.CMFJ-AI.COM."), true);
    assert.equal(needsCampusNetwork("ai.soho.komect.com"), false);
    assert.equal(needsCampusNetwork("notxmu.edu.cn"), false);

    const proxy = "socks5h://127.0.0.1:1";
    assert.equal(shouldUseSocks5("https://ids.xmu.edu.cn/authserver/login", proxy), true);
    assert.equal(shouldUseSocks5("https://fxz.cmfj-ai.com/test", proxy), true);
    assert.equal(shouldUseSocks5("https://ai.soho.komect.com/test", proxy), false);
    assert.equal(shouldUseSocks5("https://ids.xmu.edu.cn/test", null), false);
    assert.deepEqual(parseSocks5ProxyUrl("socks5h://securelink:1080"), { host: "securelink", port: 1080 });

    // Non-campus hosts still go direct via fetchImpl.
    let directCalled = false;
    await requestWithProxy(
      "https://ai.soho.komect.com/ping",
      {},
      {
        socks5Proxy: proxy,
        fetchImpl: async () => {
          directCalled = true;
          return new Response("ok", { status: 200 });
        },
      },
    );
    assert.equal(directCalled, true);

    // Campus hosts attempt the SOCKS5 tunnel (unreachable proxy 127.0.0.1:1 -> SOCKS5 error).
    await assert.rejects(
      () =>
        requestWithProxy(
          "https://ids.xmu.edu.cn/authserver/login",
          {},
          { socks5Proxy: proxy, timeoutMs: 800 },
        ),
      /SOCKS5/i,
    );
    await assert.rejects(
      () =>
        requestWithProxy(
          "https://fxz.cmfj-ai.com/ping",
          {},
          { socks5Proxy: proxy, timeoutMs: 800 },
        ),
      /SOCKS5/i,
    );
  });
});
