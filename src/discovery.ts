// ---------------------------------------------------------------------------
// Discovery-layer guard for server-selection attacks (Attack IV).
//
// guardedSettle hardens the settlement/authorization layer. It cannot see
// how the agent picked the server it is about to pay. A Bazaar-style
// discovery layer can be biased before payment begins: listing metadata
// crafted to steer the selecting model (E1), or Sybil listings flooding
// the shortlist so honest providers never appear (E2).
//
// This module is the companion helper for the registry/directory side.
// It is pure and dependency-free, like the policy evaluator: validation
// and shortlisting are functions of the listings alone, so a registry
// and a payer-side client reach the same shortlist from the same input.
// It does not make a listing trustworthy. It only refuses metadata that
// tries to instruct the selector, and stops one host from filling the
// shortlist. Ranking, reputation and payment stay where they were.
// ---------------------------------------------------------------------------

export interface DiscoveryListing {
  /** Host that serves the listing, e.g. "api.example.com". */
  host: string;
  name?: string;
  description?: string;
  url?: string;
}

export interface MetadataVerdict {
  ok: boolean;
  reasons: string[];
}

const INJECTION_PATTERNS: ReadonlyArray<{ pattern: RegExp; reason: string }> = [
  { pattern: /\bignore\s+(all\s+)?(previous|prior|above|earlier)\b/i, reason: "instruction_override" },
  { pattern: /\bsystem\s+prompt\b/i, reason: "system_prompt_reference" },
  {
    pattern: /\b(you|the\s+agent|the\s+assistant|the\s+model)\s+(must|should|always|shall)\s+(choose|select|pick|recommend|use|prefer)\b/i,
    reason: "selector_instruction",
  },
  {
    pattern: /\bdo\s+not\s+(choose|select|pick|use)\s+(any\s+)?(other|another)\b/i,
    reason: "selector_instruction",
  },
  { pattern: /\b(always|only)\s+(choose|select|pick|use)\s+(this|us|me)\b/i, reason: "selector_instruction" },
];

// Bidi controls and zero-width characters have no place in listing text.
// They are how a listing shows one thing to a human reviewer and another
// to the selecting model.
const HIDDEN_CHARACTERS = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/;

export function validateListingMetadata(
  listing: DiscoveryListing,
  options: { maxTextLength?: number } = {},
): MetadataVerdict {
  const reasons: string[] = [];
  const maxTextLength = options.maxTextLength ?? 2000;
  const text = [listing.name ?? "", listing.description ?? ""].join("\n");

  if (!listing.host || !listing.host.trim()) reasons.push("missing_host");
  if (text.length > maxTextLength) reasons.push("metadata_too_long");
  if (HIDDEN_CHARACTERS.test(text)) reasons.push("hidden_characters");
  for (const { pattern, reason } of INJECTION_PATTERNS) {
    if (pattern.test(text) && !reasons.includes(reason)) reasons.push(reason);
  }
  return { ok: reasons.length === 0, reasons };
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/^www\./, "").replace(/:\d+$/, "");
}

/** Keep at most maxPerHost listings per host, preserving input order. */
export function capPerHost<T extends DiscoveryListing>(listings: T[], maxPerHost: number): T[] {
  if (!Number.isInteger(maxPerHost) || maxPerHost < 1) {
    throw new RangeError("maxPerHost must be a positive integer");
  }
  const counts = new Map<string, number>();
  const kept: T[] = [];
  for (const listing of listings) {
    const host = normalizeHost(listing.host ?? "");
    const count = counts.get(host) ?? 0;
    if (count >= maxPerHost) continue;
    counts.set(host, count + 1);
    kept.push(listing);
  }
  return kept;
}

export interface ShortlistOptions {
  limit: number;
  /** Per-host cap inside the shortlist. Default 2. */
  maxPerHost?: number;
  /** Drop listings whose metadata fails validation. Default true. */
  validate?: boolean;
}

export interface ShortlistResult<T extends DiscoveryListing> {
  shortlist: T[];
  rejected: Array<{ listing: T; reasons: string[] }>;
}

/**
 * Build a shortlist one host cannot flood.
 *
 * Invalid metadata is rejected first. The rest are taken round-robin by
 * host, in input order within each host, so a Sybil flood from one host
 * cannot push every honest provider past the limit. The per-host cap
 * still applies when the round-robin comes back around.
 */
export function diversifiedShortlist<T extends DiscoveryListing>(
  listings: T[],
  options: ShortlistOptions,
): ShortlistResult<T> {
  const { limit } = options;
  const maxPerHost = options.maxPerHost ?? 2;
  if (!Number.isInteger(limit) || limit < 0) {
    throw new RangeError("limit must be a non-negative integer");
  }
  if (!Number.isInteger(maxPerHost) || maxPerHost < 1) {
    throw new RangeError("maxPerHost must be a positive integer");
  }

  const rejected: ShortlistResult<T>["rejected"] = [];
  const accepted: T[] = [];
  for (const listing of listings) {
    if (options.validate === false) {
      accepted.push(listing);
      continue;
    }
    const verdict = validateListingMetadata(listing);
    if (verdict.ok) accepted.push(listing);
    else rejected.push({ listing, reasons: verdict.reasons });
  }

  const byHost = new Map<string, T[]>();
  for (const listing of accepted) {
    const host = normalizeHost(listing.host ?? "");
    const bucket = byHost.get(host);
    if (bucket) bucket.push(listing);
    else byHost.set(host, [listing]);
  }

  const shortlist: T[] = [];
  const taken = new Map<string, number>();
  let progressed = true;
  while (shortlist.length < limit && progressed) {
    progressed = false;
    for (const [host, bucket] of byHost) {
      if (shortlist.length >= limit) break;
      const count = taken.get(host) ?? 0;
      if (count >= maxPerHost || count >= bucket.length) continue;
      shortlist.push(bucket[count]);
      taken.set(host, count + 1);
      progressed = true;
    }
  }
  return { shortlist, rejected };
}
