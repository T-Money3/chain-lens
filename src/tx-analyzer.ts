/**
 * Full transaction analyzer: takes a parsed transaction + prevouts,
 * and produces the complete JSON report.
 */
import type { ParsedTransaction, TxInput, TxOutput } from './tx-parser.js';
import { computeTxid, computeWtxid } from './tx-id.js';
import { computeTxSize, computeSegwitSavings } from './tx-weight.js';
import { classifyOutputScript, classifyInputScript, type OutputScriptType, type InputScriptType } from './script-classify.js';
import { disassembleScript, parseOpReturnData, detectOpReturnProtocol } from './script-asm.js';

export interface Prevout {
  txid: string;
  vout: number;
  value_sats: number;
  script_pubkey_hex: string;
}

export interface Fixture {
  network: string;
  raw_tx: string;
  prevouts: Prevout[];
}

export interface AnalyzedVin {
  txid: string;
  vout: number;
  sequence: number;
  script_sig_hex: string;
  script_asm: string;
  witness: string[];
  script_type: InputScriptType;
  address: string | null;
  prevout: {
    value_sats: number;
    script_pubkey_hex: string;
  };
  relative_timelock: RelativeTimelock;
  witness_script_asm?: string;
}

export interface AnalyzedVout {
  n: number;
  value_sats: number;
  script_pubkey_hex: string;
  script_asm: string;
  script_type: OutputScriptType;
  address: string | null;
  op_return_data_hex?: string;
  op_return_data_utf8?: string | null;
  op_return_protocol?: string;
}

export interface RelativeTimelock {
  enabled: boolean;
  type?: 'blocks' | 'time';
  value?: number;
}

export interface Warning {
  code: string;
}

export interface TxReport {
  ok: true;
  network: string;
  segwit: boolean;
  txid: string;
  wtxid: string | null;
  version: number;
  locktime: number;
  size_bytes: number;
  weight: number;
  vbytes: number;
  total_input_sats: number;
  total_output_sats: number;
  fee_sats: number;
  fee_rate_sat_vb: number;
  rbf_signaling: boolean;
  locktime_type: 'none' | 'block_height' | 'unix_timestamp';
  locktime_value: number;
  segwit_savings: {
    witness_bytes: number;
    non_witness_bytes: number;
    total_bytes: number;
    weight_actual: number;
    weight_if_legacy: number;
    savings_pct: number;
  } | null;
  vin: AnalyzedVin[];
  vout: AnalyzedVout[];
  warnings: Warning[];
}

export interface ErrorReport {
  ok: false;
  error: {
    code: string;
    message: string;
  };
}

export type Report = TxReport | ErrorReport;

/**
 * Analyze a transaction from a fixture.
 */
export function analyzeTransaction(tx: ParsedTransaction, prevouts: Prevout[], network: string): Report {
  try {
    return doAnalyze(tx, prevouts, network);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    return {
      ok: false,
      error: { code: 'INVALID_TX', message: msg },
    };
  }
}

function doAnalyze(tx: ParsedTransaction, prevouts: Prevout[], network: string): TxReport {
  // Match prevouts to inputs by (txid, vout)
  const prevoutMap = new Map<string, Prevout>();
  for (const p of prevouts) {
    const key = `${p.txid}:${p.vout}`;
    if (prevoutMap.has(key)) {
      throw new Error(`Duplicate prevout: ${key}`);
    }
    prevoutMap.set(key, p);
  }

  // Verify each input has a matching prevout
  const usedKeys = new Set<string>();
  for (const inp of tx.inputs) {
    const key = `${inp.txid}:${inp.vout}`;
    if (!prevoutMap.has(key)) {
      throw new Error(`Missing prevout for input: ${key}`);
    }
    if (usedKeys.has(key)) {
      throw new Error(`Duplicate input outpoint: ${key}`);
    }
    usedKeys.add(key);
  }

  // Verify no extra prevouts
  if (prevouts.length !== tx.inputs.length) {
    throw new Error(`Prevout count (${prevouts.length}) does not match input count (${tx.inputs.length})`);
  }

  const txid = computeTxid(tx);
  const wtxid = computeWtxid(tx);
  const sizeInfo = computeTxSize(tx);
  const segwitSavings = computeSegwitSavings(tx);

  // Analyze inputs
  let totalInputSats = 0;
  const vin: AnalyzedVin[] = [];

  for (const inp of tx.inputs) {
    const key = `${inp.txid}:${inp.vout}`;
    const prevout = prevoutMap.get(key)!;
    totalInputSats += prevout.value_sats;

    const prevoutSpk = Buffer.from(prevout.script_pubkey_hex, 'hex');
    const inputType = classifyInputScript(prevoutSpk, inp.scriptSig, inp.witness);

    // Address is derived from prevout scriptPubKey
    const addrInfo = classifyOutputScript(prevoutSpk, network);

    const vinEntry: AnalyzedVin = {
      txid: inp.txid,
      vout: inp.vout,
      sequence: inp.sequence,
      script_sig_hex: inp.scriptSig.toString('hex'),
      script_asm: disassembleScript(inp.scriptSig),
      witness: inp.witness.map(w => w.toString('hex')),
      script_type: inputType,
      address: addrInfo.address,
      prevout: {
        value_sats: prevout.value_sats,
        script_pubkey_hex: prevout.script_pubkey_hex,
      },
      relative_timelock: parseRelativeTimelock(inp.sequence, tx.version),
    };

    // For P2WSH and P2SH-P2WSH, add witness_script_asm
    if ((inputType === 'p2wsh' || inputType === 'p2sh-p2wsh') && inp.witness.length > 0) {
      const witnessScript = inp.witness[inp.witness.length - 1];
      vinEntry.witness_script_asm = disassembleScript(witnessScript);
    }

    vin.push(vinEntry);
  }

  // Analyze outputs
  let totalOutputSats = 0;
  const vout: AnalyzedVout[] = [];

  for (let i = 0; i < tx.outputs.length; i++) {
    const out = tx.outputs[i];
    const valueSats = Number(out.value);
    totalOutputSats += valueSats;

    const classification = classifyOutputScript(out.scriptPubKey, network);

    const voutEntry: AnalyzedVout = {
      n: i,
      value_sats: valueSats,
      script_pubkey_hex: out.scriptPubKey.toString('hex'),
      script_asm: disassembleScript(out.scriptPubKey),
      script_type: classification.type,
      address: classification.address,
    };

    // OP_RETURN extra fields
    if (classification.type === 'op_return') {
      const opReturnData = parseOpReturnData(out.scriptPubKey);
      const dataHex = opReturnData.toString('hex');
      voutEntry.op_return_data_hex = dataHex;

      // Try UTF-8 decode
      try {
        const utf8 = opReturnData.toString('utf8');
        // Verify it's valid UTF-8 by re-encoding
        const reEncoded = Buffer.from(utf8, 'utf8');
        if (reEncoded.equals(opReturnData)) {
          voutEntry.op_return_data_utf8 = utf8;
        } else {
          voutEntry.op_return_data_utf8 = null;
        }
      } catch {
        voutEntry.op_return_data_utf8 = null;
      }

      voutEntry.op_return_protocol = detectOpReturnProtocol(dataHex);
    }

    vout.push(voutEntry);
  }

  // Fee
  const feeSats = totalInputSats - totalOutputSats;
  if (feeSats < 0) {
    throw new Error('Negative fee: outputs exceed inputs');
  }
  const feeRateSatVb = sizeInfo.vbytes > 0
    ? Math.round((feeSats / sizeInfo.vbytes) * 100) / 100
    : 0;

  // RBF: any input with sequence < 0xfffffffe signals BIP125
  const rbfSignaling = tx.inputs.some(inp => inp.sequence < 0xfffffffe);

  // Locktime
  const locktimeType = parseLocktime(tx.locktime);

  // Warnings
  const warnings: Warning[] = [];
  if (feeSats > 1_000_000 || feeRateSatVb > 200) {
    warnings.push({ code: 'HIGH_FEE' });
  }
  for (const v of vout) {
    if (v.script_type !== 'op_return' && v.value_sats < 546) {
      warnings.push({ code: 'DUST_OUTPUT' });
      break; // only one warning needed
    }
  }
  if (vout.some(v => v.script_type === 'unknown')) {
    warnings.push({ code: 'UNKNOWN_OUTPUT_SCRIPT' });
  }
  if (rbfSignaling) {
    warnings.push({ code: 'RBF_SIGNALING' });
  }

  return {
    ok: true,
    network,
    segwit: tx.segwit,
    txid,
    wtxid,
    version: tx.version,
    locktime: tx.locktime,
    size_bytes: sizeInfo.sizeBytes,
    weight: sizeInfo.weight,
    vbytes: sizeInfo.vbytes,
    total_input_sats: totalInputSats,
    total_output_sats: totalOutputSats,
    fee_sats: feeSats,
    fee_rate_sat_vb: feeRateSatVb,
    rbf_signaling: rbfSignaling,
    locktime_type: locktimeType.type,
    locktime_value: tx.locktime,
    segwit_savings: segwitSavings,
    vin,
    vout,
    warnings,
  };
}

/**
 * Parse absolute locktime type.
 */
function parseLocktime(locktime: number): { type: 'none' | 'block_height' | 'unix_timestamp' } {
  if (locktime === 0) return { type: 'none' };
  if (locktime < 500_000_000) return { type: 'block_height' };
  return { type: 'unix_timestamp' };
}

/**
 * Parse BIP68 relative timelock from a sequence number.
 * Only applies when tx version >= 2.
 */
function parseRelativeTimelock(sequence: number, txVersion: number): RelativeTimelock {
  // BIP68: bit 31 (0x80000000) disables relative timelock
  // Only active when version >= 2
  if (txVersion < 2 || (sequence & 0x80000000) !== 0) {
    return { enabled: false };
  }

  // Bit 22 (0x00400000) determines type:
  // 0 = block-based, value = sequence & 0x0000FFFF
  // 1 = time-based, value = (sequence & 0x0000FFFF) * 512 seconds
  const isTimeBased = (sequence & 0x00400000) !== 0;
  const maskedValue = sequence & 0x0000ffff;

  if (isTimeBased) {
    return {
      enabled: true,
      type: 'time',
      value: maskedValue * 512,
    };
  } else {
    return {
      enabled: true,
      type: 'blocks',
      value: maskedValue,
    };
  }
}
