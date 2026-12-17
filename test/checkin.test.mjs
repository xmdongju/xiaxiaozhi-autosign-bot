// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { computeNextRunMs, createScheduler } from "../src/scheduler.mjs";
import {
  evaluateCheckin,
  formatCheckinReport,
  runCheckinForAccount,
  runDailyCheckinBatch,
  shanghaiDateKey,
} from "../src/xiaxiaozhi/checkin.mjs";

function makeMemoryStore(accounts) {
  const audits = new Map();
  return {
    audits,
    async listAccounts() {
      return accounts.map((a) => ({ ...a }));
    },
    async recordCheckinAudit(dateStr, entry) {
      const list = audits.get(dateStr) ?? [];
      list.push(entry);
      audits.set(dateStr, list);
      return entry;
    },
    async getCheckinAudit(dateStr) {
      return audits.get(dateStr) ?? [];
    },
  };
}

describe("checkin & scheduler", () => {
  it("computes Asia/Shanghai date key across UTC rollover", () => {
    assert.equal(shanghaiDateKey(new Date("2026-12-17T15:59:59Z")), "2026-12-17");
    assert.equal(shanghaiDateKey(new Date("2026-12-17T16:00:00Z")), "2026-12-18");
  });

  it("evaluates FIRST_LOGIN priority and same-day mutual exclusion", () => {
    const first = evaluateCheckin({
      config: { enabled: true, firstGiftEnabled: true, dailyGiftEnabled: true },
      eligibility: {
        firstGift: { canReceive: true, amount: 10_000_000 },
        dailyGift: { canReceive: true, amount: 5_000_000 },
      },
    });
    assert.equal(first.action, "FIRST_LOGIN");

    const already = evaluateCheckin({
      config: { enabled: true },
      eligibility: {
        firstGift: { canReceive: false, receivedToday: true },
        dailyGift: { canReceive: false, blockReason: "FIRST_GIFT_RECEIVED_TODAY" },
      },
    });
    assert.equal(already.status, "already");

    const disabled = evaluateCheckin({
      config: { enabled: false },
      eligibility: { dailyGift: { canReceive: true } },
    });
    assert.equal(disabled.status, "skipped");
  });

  it("deduplicates concurrent check-ins for the same account", async () => {
    let receiveCalls = 0;
    const seenKeys = [];
    const client = {
      async getActivitySummary() {
        await new Promise((r) => setTimeout(r, 20));
        return {
          ok: true,
          config: { enabled: true },
          eligibility: { dailyGift: { canReceive: true, amount: 5_000_000 } },
        };
      },
      async receiveGift(_acc, giftType, idempotencyKey) {
        receiveCalls += 1;
        seenKeys.push(idempotencyKey);
        return { ok: true, outcome: "claimed", credit: 5_000_000, message: `claimed ${giftType}` };
      },
    };
    const account = { qq: "123456789", accessToken: "tok_syn", macKey: "mac_syn", uid: "u_42", autoCheckin: true };
    const store = makeMemoryStore([account]);
    const now = new Date("2026-12-18T00:10:00Z"); // 08:10 CST

    const [r1, r2] = await Promise.all([
      runCheckinForAccount({ client, store, account, now }),
      runCheckinForAccount({ client, store, account, now }),
    ]);
    assert.equal(receiveCalls, 1);
    assert.deepEqual(seenKeys, ["u_42-DAILY-20261218"]);
    assert.equal(r1.status, "claimed");
    assert.equal(r2.qqMasked, "123***89");
  });

  it("runs batch for enabled accounts only and formats masked report", async () => {
    const accounts = [
      { qq: "100010001", accessToken: "tok1", macKey: "mac1", uid: "u1", autoCheckin: true },
      { qq: "100020002", accessToken: "tok2", macKey: "mac2", uid: "u2", autoCheckin: false },
      { qq: "100030003", accessToken: "tok3", macKey: "mac3", uid: "u3", autoCheckin: true },
    ];
    const store = makeMemoryStore(accounts);
    const client = {
      async getActivitySummary(acc) {
        if (acc.qq === "100030003") return { ok: false, authExpired: true };
        return { ok: true, config: { enabled: true }, eligibility: { dailyGift: { canReceive: true, amount: 5_000_000 } } };
      },
      async receiveGift() {
        return { ok: true, outcome: "claimed", credit: 5_000_000, message: "ok" };
      },
    };
    const sleeps = [];
    const batch = await runDailyCheckinBatch({
      client,
      store,
      now: new Date("2026-12-18T00:10:00Z"),
      jitterSec: 5,
      sleepImpl: async (ms) => sleeps.push(ms),
    });
    assert.equal(batch.total, 2);
    assert.equal(batch.claimed, 1);
    assert.equal(batch.authExpired, 1);
    assert.ok(sleeps.length <= 1);

    const report = formatCheckinReport(batch.date, batch.entries);
    assert.ok(report.includes("100***01"));
    assert.ok(report.includes("100***03"));
    assert.ok(!report.includes("100010001"));
    assert.ok(!report.includes("100030003"));
    assert.ok(report.includes("500万"));
    assert.ok(formatCheckinReport("2026-12-18", []).includes("暂无签到记录"));
  });

  it("computes next Asia/Shanghai run time and starts/stops cleanly", () => {
    // 07:59 CST (23:59Z Dec 17) -> 08:10 CST (00:10Z Dec 18)
    const before = Date.parse("2026-12-17T23:59:00Z");
    assert.equal(new Date(computeNextRunMs({ hour: 8, minute: 10, nowMs: before })).toISOString(), "2026-12-18T00:10:00.000Z");
    // 08:10 CST exact -> next day 08:10 CST
    const exact = Date.parse("2026-12-18T00:10:00Z");
    assert.equal(new Date(computeNextRunMs({ hour: 8, minute: 10, nowMs: exact })).toISOString(), "2026-12-19T00:10:00.000Z");

    const sched = createScheduler({ hour: 8, minute: 10, onRun: async () => {}, nowImpl: () => before });
    assert.equal(sched.nextRunAt(), null);
    sched.start();
    assert.equal(sched.nextRunAt(), "2026-12-18T00:10:00.000Z");
    sched.stop();
    assert.equal(sched.nextRunAt(), null);
  });
});
