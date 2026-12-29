import { test } from "node:test";
import assert from "node:assert/strict";
import {
  MemoryNonceStore,
  guardedSettle,
  requiredConfirmations,
} from "../dist/index.js";

// Attack I-A (arXiv:2605.11781): revert-grant under optimistic execution.
// A settlement reported confirmed at a shallow depth can be reorged away
// after the resource ships, so depth is gated by value (Corollary 10).

test("requiredConfirmations: Corollary 10 tier boundaries (USDC atomic units)", () => {
  assert.equal(requiredConfirmations(0n), 3);
  assert.equal(requiredConfirmations(999_999n), 3, "sub-$1");
  assert.equal(requiredConfirmations(1_000_000n), 6, "exactly $1 leaves the low tier");
  assert.equal(requiredConfirmations("10000000"), 6, "exactly $10 stays mid");
  assert.equal(requiredConfirmations(10_000_001n), 12, "above $10");
  assert.equal(requiredConfirmations(1_000_000_000n), 12);
});

test("requiredConfirmations: tiers and scale are configurable, bad input throws", () => {
  assert.equal(requiredConfirmations(5n, { atomicPerUnit: 10n, low: 1, mid: 2, high: 4 }), 1);
  assert.equal(requiredConfirmations(100n, { atomicPerUnit: 10n, low: 1, mid: 2, high: 4 }), 2);
  assert.equal(requiredConfirmations(101n, { atomicPerUnit: 10n, low: 1, mid: 2, high: 4 }), 4);
  assert.throws(() => requiredConfirmations(-1n), RangeError);
  assert.throws(() => requiredConfirmations("1.5"), RangeError);
  assert.throws(() => requiredConfirmations(1n, { low: 0 }), RangeError);
});

function settlerAtDepth(confirmations) {
  return async () => ({ status: "confirmed", transaction: "0xtx", confirmations });
}

test("guardedSettle refuses success below the required depth, nonce stays locked", async () => {
  const store = new MemoryNonceStore();
  const res = await guardedSettle({}, {
    nonce: "n-shallow",
    store,
    settler: settlerAtDepth(2),
    amountAtomic: 500_000n, // sub-$1, requires 3
  });
  assert.equal(res.success, false);
  assert.equal(res.reason, "insufficient_confirmations_locked");
  assert.equal(res.confirmations, 2);
  assert.equal(res.requiredConfirmations, 3);
  assert.equal(await store.state("n-shallow"), "pending", "locked, not released, not settled");
});

test("guardedSettle honors confirmed at or above the required depth", async () => {
  const store = new MemoryNonceStore();
  const res = await guardedSettle({}, {
    nonce: "n-deep",
    store,
    settler: settlerAtDepth(12),
    amountAtomic: 25_000_000n, // $25, requires 12
  });
  assert.equal(res.success, true);
  assert.equal(res.transaction, "0xtx");
  assert.equal(await store.state("n-deep"), "settled");
});

test("missing or NaN depth never succeeds when gating is configured", async () => {
  for (const [nonce, confirmations] of [
    ["n-missing", undefined],
    ["n-nan", Number.NaN],
    ["n-inf", Number.POSITIVE_INFINITY],
  ]) {
    const store = new MemoryNonceStore();
    const res = await guardedSettle({}, {
      nonce,
      store,
      settler: settlerAtDepth(confirmations),
      minConfirmations: 3,
    });
    assert.equal(res.success, false, `${nonce} must fail closed`);
    assert.equal(res.reason, "insufficient_confirmations_locked");
    assert.equal(await store.state(nonce), "pending");
  }
});

test("minConfirmations and amountAtomic combine by taking the deeper gate", async () => {
  const store = new MemoryNonceStore();
  const res = await guardedSettle({}, {
    nonce: "n-both",
    store,
    settler: settlerAtDepth(6),
    minConfirmations: 3,
    amountAtomic: 25_000_000n, // derives 12, deeper than the explicit 3
  });
  assert.equal(res.success, false);
  assert.equal(res.requiredConfirmations, 12);
});

test("without gating configured, confirmed behaves exactly as before", async () => {
  const store = new MemoryNonceStore();
  const res = await guardedSettle({}, {
    nonce: "n-legacy",
    store,
    settler: async () => ({ status: "confirmed", transaction: "0xold" }),
  });
  assert.equal(res.success, true);
  assert.equal(await store.state("n-legacy"), "settled");
});
