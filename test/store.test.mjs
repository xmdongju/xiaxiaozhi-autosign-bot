// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { createStore } from "../src/crypto-store.mjs";

async function withTempDir(fn) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "xxz-store-test-"));
  try {
    await fn(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

describe("crypto-store", () => {
  it("encrypts accounts at rest and strips raw phone/password fields", async () => {
    await withTempDir(async (dir) => {
      const key = randomBytes(32);
      const store = createStore({ dataDir: dir, masterKey: key });
      const fakePhone = "138" + "0013" + "8001";

      const saved = await store.saveAccount("100010001", {
        accessToken: "tok_synthetic_alpha",
        macKey: "mac_synthetic_alpha",
        refreshToken: "ref_synthetic_alpha",
        tenantId: "10",
        uid: "u_syn_1",
        phone: fakePhone,
        smsCode: "123456",
        password: "pw_never_save",
      });
      assert.equal(saved.qq, "100010001");
      assert.equal(saved.autoCheckin, true);
      assert.equal("phone" in saved, false);
      assert.equal("smsCode" in saved, false);
      assert.equal("password" in saved, false);

      const rawFile = await fs.readFile(path.join(dir, "accounts.enc.json"), "utf8");
      assert.ok(!rawFile.includes("tok_synthetic_alpha"));
      assert.ok(!rawFile.includes("mac_synthetic_alpha"));
      assert.ok(!rawFile.includes("100010001"));
      assert.ok(!rawFile.includes(fakePhone));

      const fetched = await store.getAccount("100010001");
      assert.equal(fetched.accessToken, "tok_synthetic_alpha");
      assert.equal(fetched.macKey, "mac_synthetic_alpha");
      assert.equal(fetched.uid, "u_syn_1");

      const updated = await store.setAutoCheckin("100010001", false);
      assert.equal(updated.autoCheckin, false);
      assert.equal((await store.setAutoCheckin("99999", true)), null);

      assert.equal(await store.deleteAccount("100010001"), true);
      assert.equal(await store.deleteAccount("100010001"), false);
      assert.equal(await store.getAccount("100010001"), null);
    });
  });

  it("rejects wrong master key and tampered ciphertext", async () => {
    await withTempDir(async (dir) => {
      const key1 = randomBytes(32);
      const key2 = randomBytes(32);
      const store1 = createStore({ dataDir: dir, masterKey: key1 });
      await store1.saveAccount("10001", { accessToken: "tok_syn_1", macKey: "mac_syn_1" });

      const storeWrong = createStore({ dataDir: dir, masterKey: key2 });
      await assert.rejects(() => storeWrong.getAccount("10001"), /decrypt/i);

      const filePath = path.join(dir, "accounts.enc.json");
      const env = JSON.parse(await fs.readFile(filePath, "utf8"));
      const buf = Buffer.from(env.ct, "base64");
      buf[0] ^= 0xff;
      env.ct = buf.toString("base64");
      await fs.writeFile(filePath, JSON.stringify(env), "utf8");
      await assert.rejects(() => store1.listAccounts(), /decrypt/i);
    });
  });

  it("handles concurrent saveAccount calls safely", async () => {
    await withTempDir(async (dir) => {
      const store = createStore({ dataDir: dir, masterKey: randomBytes(32) });
      await Promise.all(
        Array.from({ length: 12 }, (_, i) =>
          store.saveAccount(String(10000 + i), {
            accessToken: `tok_syn_${i}`,
            macKey: `mac_syn_${i}`,
          }),
        ),
      );
      const list = await store.listAccounts();
      assert.equal(list.length, 12);
    });
  });

  it("stores masked-only audit logs and retains at most 30 days", async () => {
    await withTempDir(async (dir) => {
      const store = createStore({ dataDir: dir, masterKey: randomBytes(32) });
      const fakePhone = "137" + "0013" + "7000";
      for (let day = 1; day <= 35; day += 1) {
        const d = `2026-01-${String(day).padStart(2, "0")}`;
        await store.recordCheckinAudit(d, {
          qqMasked: "123456789", // intentionally raw to verify defensive masking
          status: "claimed",
          credit: 5000000,
          message: `ok for ${fakePhone}`,
        });
      }
      const rawAudit = await fs.readFile(path.join(dir, "checkin-audit.json"), "utf8");
      assert.ok(!rawAudit.includes("123456789"));
      assert.ok(!rawAudit.includes(fakePhone));
      const parsed = JSON.parse(rawAudit);
      assert.equal(Object.keys(parsed.days).length, 30);
      assert.equal(parsed.days["2026-01-01"], undefined);
      const latest = await store.getCheckinAudit("2026-01-35");
      assert.equal(latest.length, 1);
      assert.equal(latest[0].qqMasked, "123***89");

      // Repeat same-day "already" must preserve existing "claimed" status and credit.
      const repeat = await store.recordCheckinAudit("2026-01-35", {
        qqMasked: "123***89",
        status: "already",
        message: "already claimed",
      });
      assert.equal(repeat.status, "claimed");
      assert.equal(repeat.credit, 5000000);
      const afterRepeat = await store.getCheckinAudit("2026-01-35");
      assert.equal(afterRepeat[0].status, "claimed");
      assert.equal(afterRepeat[0].credit, 5000000);
    });
  });
});
