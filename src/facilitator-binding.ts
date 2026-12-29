// ---------------------------------------------------------------------------
// Facilitator-bound settlement (Attack I-B, arXiv:2605.11781 section 3.1.2).
//
// EIP-3009 transferWithAuthorization and an unbound Permit2 settle() are
// caller-unbound: anyone who observes the signed payment header can submit
// the authorization first, consuming the nonce. The payer is charged to the
// signed recipient, the honest facilitator's settlement reverts, and the
// resource is denied. Binding the request (F1) and linearizing the nonce
// (F2) do not bind WHO may settle.
//
// This module is the off-chain half of mitigation M2: a pure check a
// facilitator or settlement contract wrapper mirrors on-chain as
// msg.sender == endorsed facilitator. It cannot make the token itself
// caller-bound. A direct-to-token EIP-3009 submission still pays the signed
// recipient (no theft) but can grief the honest path, so the authoritative
// settlement record must live behind an allow-listed facilitator, as in
// X402Facilitator.settle with its onlyFacilitator allow-list.
// ---------------------------------------------------------------------------

export type SettlementScheme = "permit2" | "eip3009";

export interface FacilitatorBindingInput {
  scheme: SettlementScheme;
  /** msg.sender of the settle() call, or the account about to submit. */
  caller: string;
  /** Facilitator(s) the payer or merchant endorsed for this payment. */
  endorsedFacilitators: readonly string[];
  /**
   * Permit2 only: Witness.facilitator committed in the signed witness.
   * Required for permit2; ignored for eip3009, which has no witness.
   */
  witnessFacilitator?: string;
  /**
   * EIP-3009 only: true when settlement goes through a wrapper contract
   * that enforces an onlyFacilitator allow-list. A direct-to-token call
   * is never bound, whoever submits it.
   */
  viaBoundWrapper?: boolean;
}

export type FacilitatorBindingReason =
  | "bound"
  | "caller_not_endorsed"
  | "witness_missing"
  | "witness_not_endorsed"
  | "caller_not_witness_facilitator"
  | "direct_to_token_unbound";

export interface FacilitatorBindingVerdict {
  bound: boolean;
  reason: FacilitatorBindingReason;
  /** Residual risk that remains even when bound, stated plainly. */
  residual: string;
}

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;

export function normalizeAddress(address: string): string {
  if (typeof address !== "string" || !ADDRESS.test(address.trim())) {
    throw new TypeError(`not an EVM address: ${String(address)}`);
  }
  return address.trim().toLowerCase();
}

const PERMIT2_RESIDUAL =
  "Binding holds only if settle() enforces msg.sender == Witness.facilitator on-chain; this check mirrors that rule, it does not replace it.";
const EIP3009_RESIDUAL =
  "EIP-3009 transferWithAuthorization cannot itself be made caller-bound: a direct-to-token submission still pays the signed recipient (no theft) but can consume the nonce and grief the honest path. Keep the authoritative settlement record behind an allow-listed facilitator (X402Facilitator.settle onlyFacilitator) so a preempted nonce is not mistaken for a settled payment.";

/**
 * Decide whether a settlement attempt is bound to an endorsed facilitator.
 * Fails closed: malformed addresses throw, a missing Permit2 witness or a
 * direct-to-token EIP-3009 call is never bound.
 */
export function checkFacilitatorBinding(
  input: FacilitatorBindingInput,
): FacilitatorBindingVerdict {
  const caller = normalizeAddress(input.caller);
  if (!input.endorsedFacilitators?.length) {
    throw new TypeError("endorsedFacilitators must not be empty");
  }
  const endorsed = new Set(input.endorsedFacilitators.map(normalizeAddress));

  if (input.scheme === "permit2") {
    if (!input.witnessFacilitator) {
      return { bound: false, reason: "witness_missing", residual: PERMIT2_RESIDUAL };
    }
    const witness = normalizeAddress(input.witnessFacilitator);
    if (!endorsed.has(witness)) {
      return { bound: false, reason: "witness_not_endorsed", residual: PERMIT2_RESIDUAL };
    }
    if (caller !== witness) {
      return {
        bound: false,
        reason: "caller_not_witness_facilitator",
        residual: PERMIT2_RESIDUAL,
      };
    }
    return { bound: true, reason: "bound", residual: PERMIT2_RESIDUAL };
  }

  if (input.scheme === "eip3009") {
    if (!input.viaBoundWrapper) {
      return { bound: false, reason: "direct_to_token_unbound", residual: EIP3009_RESIDUAL };
    }
    if (!endorsed.has(caller)) {
      return { bound: false, reason: "caller_not_endorsed", residual: EIP3009_RESIDUAL };
    }
    return { bound: true, reason: "bound", residual: EIP3009_RESIDUAL };
  }

  throw new TypeError(`unknown settlement scheme: ${String(input.scheme)}`);
}

/** Throwing form for call sites that must not proceed unbound. */
export function assertFacilitatorBound(input: FacilitatorBindingInput): void {
  const verdict = checkFacilitatorBinding(input);
  if (!verdict.bound) {
    throw new Error(`settlement is not facilitator-bound: ${verdict.reason}`);
  }
}
