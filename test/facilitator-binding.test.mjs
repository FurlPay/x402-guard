import { test } from "node:test";
import assert from "node:assert/strict";
import {
  checkFacilitatorBinding,
  assertFacilitatorBound,
  normalizeAddress,
} from "../dist/facilitator-binding.js";

const FACILITATOR = "0x1111111111111111111111111111111111111111";
const OTHER = "0x2222222222222222222222222222222222222222";
const OBSERVER = "0x3333333333333333333333333333333333333333";

test("permit2: endorsed witness facilitator settling itself is bound", () => {
  const v = checkFacilitatorBinding({
    scheme: "permit2",
    caller: FACILITATOR.toUpperCase().replace("0X", "0x"),
    endorsedFacilitators: [FACILITATOR],
    witnessFacilitator: FACILITATOR,
  });
  assert.equal(v.bound, true);
  assert.equal(v.reason, "bound");
});

test("permit2: an observer preempting settlement is not bound", () => {
  const v = checkFacilitatorBinding({
    scheme: "permit2",
    caller: OBSERVER,
    endorsedFacilitators: [FACILITATOR],
    witnessFacilitator: FACILITATOR,
  });
  assert.equal(v.bound, false);
  assert.equal(v.reason, "caller_not_witness_facilitator");
  assert.throws(
    () =>
      assertFacilitatorBound({
        scheme: "permit2",
        caller: OBSERVER,
        endorsedFacilitators: [FACILITATOR],
        witnessFacilitator: FACILITATOR,
      }),
    /caller_not_witness_facilitator/,
  );
});

test("permit2: missing or unendorsed witness fails closed", () => {
  assert.equal(
    checkFacilitatorBinding({
      scheme: "permit2",
      caller: FACILITATOR,
      endorsedFacilitators: [FACILITATOR],
    }).reason,
    "witness_missing",
  );
  assert.equal(
    checkFacilitatorBinding({
      scheme: "permit2",
      caller: OTHER,
      endorsedFacilitators: [FACILITATOR],
      witnessFacilitator: OTHER,
    }).reason,
    "witness_not_endorsed",
  );
});

test("eip3009: direct-to-token is never bound, even for the facilitator", () => {
  const v = checkFacilitatorBinding({
    scheme: "eip3009",
    caller: FACILITATOR,
    endorsedFacilitators: [FACILITATOR],
  });
  assert.equal(v.bound, false);
  assert.equal(v.reason, "direct_to_token_unbound");
  assert.match(v.residual, /onlyFacilitator/);
});

test("eip3009: bound wrapper admits endorsed caller, refuses others", () => {
  assert.equal(
    checkFacilitatorBinding({
      scheme: "eip3009",
      caller: FACILITATOR,
      endorsedFacilitators: [FACILITATOR, OTHER],
      viaBoundWrapper: true,
    }).bound,
    true,
  );
  assert.equal(
    checkFacilitatorBinding({
      scheme: "eip3009",
      caller: OBSERVER,
      endorsedFacilitators: [FACILITATOR],
      viaBoundWrapper: true,
    }).reason,
    "caller_not_endorsed",
  );
});

test("malformed input throws instead of guessing", () => {
  assert.throws(() => normalizeAddress("0x123"), TypeError);
  assert.throws(
    () =>
      checkFacilitatorBinding({
        scheme: "permit2",
        caller: FACILITATOR,
        endorsedFacilitators: [],
        witnessFacilitator: FACILITATOR,
      }),
    TypeError,
  );
});
