/**
 * Compute transaction size, weight, and vbytes per BIP141.
 *
 * weight = non_witness_bytes * 4 + witness_bytes * 1
 * vbytes = ceil(weight / 4)
 * size_bytes = total serialized size
 */
import type { ParsedTransaction } from './tx-parser.js';
import { buildLegacySerialization, buildWitnessSerialization } from './tx-id.js';

export interface TxSizeInfo {
  sizeBytes: number;           // total serialized size
  weight: number;              // BIP141 weight units
  vbytes: number;              // virtual bytes = ceil(weight/4)
  nonWitnessBytes: number;     // legacy-serialized size
  witnessBytes: number;        // witness-only bytes (marker+flag+witness stacks)
}

export function computeTxSize(tx: ParsedTransaction): TxSizeInfo {
  // Use the byte counts computed during parsing (more reliable than rebuilding).
  // The parser tracks nonWitnessBytes, witnessBytes, and totalBytes exactly
  // from the original serialization, avoiding any discrepancies from
  // CompactSize encoding differences during reconstruction.
  const nonWitnessBytes = tx.nonWitnessBytes;
  const witnessBytes = tx.witnessBytes;
  const sizeBytes = tx.totalBytes;

  // BIP141: weight = base_size * 4 + witness_size * 1
  const weight = nonWitnessBytes * 4 + witnessBytes;
  const vbytes = Math.ceil(weight / 4);

  return {
    sizeBytes,
    weight,
    vbytes,
    nonWitnessBytes,
    witnessBytes,
  };
}

export interface SegwitSavings {
  witness_bytes: number;
  non_witness_bytes: number;
  total_bytes: number;
  weight_actual: number;
  weight_if_legacy: number;
  savings_pct: number;
}

/**
 * Compute segwit savings info. Returns null for non-segwit transactions.
 */
export function computeSegwitSavings(tx: ParsedTransaction): SegwitSavings | null {
  if (!tx.segwit) return null;

  const sizeInfo = computeTxSize(tx);
  const weightActual = sizeInfo.weight;

  // If this were legacy: all bytes would be counted at weight 4
  const weightIfLegacy = sizeInfo.sizeBytes * 4;

  const savingsPct = weightIfLegacy > 0
    ? Math.round(((weightIfLegacy - weightActual) / weightIfLegacy) * 10000) / 100
    : 0;

  return {
    witness_bytes: sizeInfo.witnessBytes,
    non_witness_bytes: sizeInfo.nonWitnessBytes,
    total_bytes: sizeInfo.sizeBytes,
    weight_actual: weightActual,
    weight_if_legacy: weightIfLegacy,
    savings_pct: savingsPct,
  };
}
