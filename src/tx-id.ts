/**
 * Compute txid and wtxid from a parsed transaction.
 *
 * txid = SHA256d of the legacy serialization (no witness data).
 * wtxid = SHA256d of the full serialization (with witness for segwit txs).
 * For non-segwit txs, wtxid is null per spec.
 *
 * Display format: reversed hex (big-endian).
 */
import { createHash } from 'crypto';
import type { ParsedTransaction } from './tx-parser.js';

function sha256(data: Buffer): Buffer {
  return createHash('sha256').update(data).digest();
}

function sha256d(data: Buffer): Buffer {
  return sha256(sha256(data));
}

/**
 * Build the legacy (non-witness) serialization of a transaction.
 * This is: version + vin + vout + locktime, without marker/flag/witness.
 */
export function buildLegacySerialization(tx: ParsedTransaction): Buffer {
  const parts: Buffer[] = [];

  // version (4 bytes, LE)
  const versionBuf = Buffer.alloc(4);
  versionBuf.writeInt32LE(tx.version, 0);
  parts.push(versionBuf);

  // input count (compact size)
  parts.push(encodeCompactSize(tx.inputs.length));

  // inputs
  for (const inp of tx.inputs) {
    // txid in internal byte order (reversed from display)
    const txidBuf = Buffer.from(inp.txid, 'hex');
    const txidInternal = Buffer.from(txidBuf).reverse();
    parts.push(txidInternal);

    // vout (4 bytes, LE)
    const voutBuf = Buffer.alloc(4);
    voutBuf.writeUInt32LE(inp.vout, 0);
    parts.push(voutBuf);

    // scriptSig
    parts.push(encodeCompactSize(inp.scriptSig.length));
    parts.push(inp.scriptSig);

    // sequence (4 bytes, LE)
    const seqBuf = Buffer.alloc(4);
    seqBuf.writeUInt32LE(inp.sequence, 0);
    parts.push(seqBuf);
  }

  // output count (compact size)
  parts.push(encodeCompactSize(tx.outputs.length));

  // outputs
  for (const out of tx.outputs) {
    // value (8 bytes, LE)
    const valBuf = Buffer.alloc(8);
    valBuf.writeBigUInt64LE(BigInt(out.value), 0);
    parts.push(valBuf);

    // scriptPubKey
    parts.push(encodeCompactSize(out.scriptPubKey.length));
    parts.push(out.scriptPubKey);
  }

  // locktime (4 bytes, LE)
  const locktimeBuf = Buffer.alloc(4);
  locktimeBuf.writeUInt32LE(tx.locktime, 0);
  parts.push(locktimeBuf);

  return Buffer.concat(parts);
}

/**
 * Build the full witness serialization of a transaction.
 */
export function buildWitnessSerialization(tx: ParsedTransaction): Buffer {
  if (!tx.segwit) {
    return buildLegacySerialization(tx);
  }

  const parts: Buffer[] = [];

  // version (4 bytes, LE)
  const versionBuf = Buffer.alloc(4);
  versionBuf.writeInt32LE(tx.version, 0);
  parts.push(versionBuf);

  // marker + flag
  parts.push(Buffer.from([0x00, 0x01]));

  // input count
  parts.push(encodeCompactSize(tx.inputs.length));

  // inputs
  for (const inp of tx.inputs) {
    const txidBuf = Buffer.from(inp.txid, 'hex');
    const txidInternal = Buffer.from(txidBuf).reverse();
    parts.push(txidInternal);

    const voutBuf = Buffer.alloc(4);
    voutBuf.writeUInt32LE(inp.vout, 0);
    parts.push(voutBuf);

    parts.push(encodeCompactSize(inp.scriptSig.length));
    parts.push(inp.scriptSig);

    const seqBuf = Buffer.alloc(4);
    seqBuf.writeUInt32LE(inp.sequence, 0);
    parts.push(seqBuf);
  }

  // output count
  parts.push(encodeCompactSize(tx.outputs.length));

  // outputs
  for (const out of tx.outputs) {
    const valBuf = Buffer.alloc(8);
    valBuf.writeBigUInt64LE(BigInt(out.value), 0);
    parts.push(valBuf);

    parts.push(encodeCompactSize(out.scriptPubKey.length));
    parts.push(out.scriptPubKey);
  }

  // witness
  for (const inp of tx.inputs) {
    parts.push(encodeCompactSize(inp.witness.length));
    for (const item of inp.witness) {
      parts.push(encodeCompactSize(item.length));
      parts.push(item);
    }
  }

  // locktime
  const locktimeBuf = Buffer.alloc(4);
  locktimeBuf.writeUInt32LE(tx.locktime, 0);
  parts.push(locktimeBuf);

  return Buffer.concat(parts);
}

/**
 * Compute the txid (SHA256d of legacy serialization, reversed for display).
 */
export function computeTxid(tx: ParsedTransaction): string {
  const legacyBytes = buildLegacySerialization(tx);
  const hash = sha256d(legacyBytes);
  return Buffer.from(hash).reverse().toString('hex');
}

/**
 * Compute the wtxid (SHA256d of full witness serialization, reversed for display).
 * Returns null for non-segwit transactions per spec.
 */
export function computeWtxid(tx: ParsedTransaction): string | null {
  if (!tx.segwit) return null;
  const witnessBytes = buildWitnessSerialization(tx);
  const hash = sha256d(witnessBytes);
  return Buffer.from(hash).reverse().toString('hex');
}

/**
 * Encode a number as a Bitcoin CompactSize varint.
 */
export function encodeCompactSize(value: number): Buffer {
  if (value < 0xfd) {
    return Buffer.from([value]);
  } else if (value <= 0xffff) {
    const buf = Buffer.alloc(3);
    buf[0] = 0xfd;
    buf.writeUInt16LE(value, 1);
    return buf;
  } else if (value <= 0xffffffff) {
    const buf = Buffer.alloc(5);
    buf[0] = 0xfe;
    buf.writeUInt32LE(value, 1);
    return buf;
  } else {
    const buf = Buffer.alloc(9);
    buf[0] = 0xff;
    buf.writeBigUInt64LE(BigInt(value), 1);
    return buf;
  }
}
