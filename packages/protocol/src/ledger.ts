import { z } from "zod";
import {
  EpochMsSchema,
  HandleSchema,
  PeerIdSchema,
  TaskIdSchema,
  TaskModeSchema,
} from "./state.js";

export const UsageStatsSchema = z.object({
  input_tokens: z.number().int().nonnegative(),
  cached_input_tokens: z.number().int().nonnegative(),
  output_tokens: z.number().int().nonnegative(),
});
export type UsageStats = z.infer<typeof UsageStatsSchema>;

export const DEFAULT_POINT_WEIGHTS = {
  uncachedInput: 1.0,
  cachedInput: 0.1,
  output: 4.0,
} as const;

export interface PointWeights {
  readonly uncachedInput: number;
  readonly cachedInput: number;
  readonly output: number;
}

export function calculatePoints(
  usage: UsageStats,
  weights: PointWeights = DEFAULT_POINT_WEIGHTS,
): number {
  const uncached = Math.max(0, usage.input_tokens - usage.cached_input_tokens);
  return Math.round(
    uncached * weights.uncachedInput +
      usage.cached_input_tokens * weights.cachedInput +
      usage.output_tokens * weights.output,
  );
}

export const LedgerEntrySchema = z.object({
  entry_id: z.string().min(1),
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  borrower_id: PeerIdSchema,
  borrower_handle: HandleSchema.optional(),
  lender_id: PeerIdSchema,
  lender_handle: HandleSchema.optional(),
  mode: TaskModeSchema,
  input_tokens: z.number().int().nonnegative(),
  cached_input_tokens: z.number().int().nonnegative(),
  output_tokens: z.number().int().nonnegative(),
  duration_ms: z.number().int().nonnegative(),
  points: z.number().int().nonnegative(),
  recorded_at: EpochMsSchema,
});
export type LedgerEntry = z.infer<typeof LedgerEntrySchema>;

export const PeerLedgerSummarySchema = z.object({
  peer_id: PeerIdSchema,
  handle: HandleSchema,
  lent_turns: z.number().int().nonnegative(),
  borrowed_turns: z.number().int().nonnegative(),
  lent_input_tokens: z.number().int().nonnegative(),
  lent_cached_input_tokens: z.number().int().nonnegative(),
  lent_output_tokens: z.number().int().nonnegative(),
  borrowed_input_tokens: z.number().int().nonnegative(),
  borrowed_cached_input_tokens: z.number().int().nonnegative(),
  borrowed_output_tokens: z.number().int().nonnegative(),
  lent_points: z.number().int().nonnegative(),
  borrowed_points: z.number().int().nonnegative(),
  net_points: z.number().int(),
});
export type PeerLedgerSummary = z.infer<typeof PeerLedgerSummarySchema>;

export const LedgerResponseSchema = z.object({
  since: EpochMsSchema.nullable().optional(),
  peers: z.array(PeerLedgerSummarySchema),
  entries: z.array(LedgerEntrySchema),
});
export type LedgerResponse = z.infer<typeof LedgerResponseSchema>;

export function formatCompactTokens(n: number): string {
  if (!Number.isFinite(n) || n < 0) {
    throw new RangeError(`Token count must be a non-negative finite number, got ${n}`);
  }
  const rounded = Math.round(n);
  if (rounded < 1_000) {
    return String(rounded);
  }
  if (rounded < 1_000_000) {
    const k = Math.round((rounded / 1_000) * 10) / 10;
    if (k >= 1_000) {
      return "1m";
    }
    return `${Number.isInteger(k) ? k : k.toFixed(1)}k`;
  }
  if (rounded < 1_000_000_000) {
    const m = Math.round((rounded / 1_000_000) * 10) / 10;
    if (m >= 1_000) {
      return "1b";
    }
    return `${Number.isInteger(m) ? m : m.toFixed(1)}m`;
  }
  const b = Math.round((rounded / 1_000_000_000) * 10) / 10;
  return `${Number.isInteger(b) ? b : b.toFixed(1)}b`;
}

const TOKEN_LIMIT_PATTERN = /^(\d+(?:\.\d+)?)\s*([kmb])?$/i;
const UNIT_EXPONENTS: Readonly<Record<string, number>> = {
  k: 3,
  m: 6,
  b: 9,
};

export function parseTokenLimit(input: string): number {
  const trimmed = input.trim();
  const match = TOKEN_LIMIT_PATTERN.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid token limit: "${input}"`);
  }
  const numStr = match[1];
  const unit = match[2]?.toLowerCase();
  if (!numStr) {
    throw new Error(`Invalid token limit: "${input}"`);
  }

  const exponent = unit ? (UNIT_EXPONENTS[unit] ?? 0) : 0;
  const dotIndex = numStr.indexOf(".");
  const intPart = dotIndex === -1 ? numStr : numStr.slice(0, dotIndex);
  const fracPart = dotIndex === -1 ? "" : numStr.slice(dotIndex + 1);

  if (fracPart.length > 0 && exponent === 0) {
    throw new Error(`Token limit without unit must be an integer: "${input}"`);
  }

  const trimmedFrac = fracPart.replace(/0+$/, "");
  if (trimmedFrac.length > exponent) {
    throw new Error(`Token limit resolves to fractional tokens: "${input}"`);
  }

  const combined = `${intPart}${trimmedFrac.padEnd(exponent, "0")}`;
  const value = Number(combined);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`Token limit must be a positive safe integer: "${input}"`);
  }
  return value;
}
