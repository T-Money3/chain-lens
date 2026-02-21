/**
 * Bitcoin raw transaction deserializer.
 * Supports both legacy and SegWit (BIP144) serialization formats.
 */
import { BufferReader } from './buffer-reader.js';

export interface TxInput {
  txid: string;         // 32-byte hash, reversed hex (display order)
  vout: number;         // output index (uint32)
  scriptSig: Buffer;    // raw scriptSig bytes
  sequence: number;     // uint32
  witness: Buffer[];    // witness stack items (empty array for legacy)
}

export interface TxOutput {
  value: bigint;        // satoshis (int64)
  scriptPubKey: Buffer; // raw scriptPubKey bytes
}

export interface ParsedTransaction {
  version: number;      // int32
  inputs: TxInput[];
  outputs: TxOutput[];
  locktime: number;     // uint32
  segwit: boolean;      // true if segwit marker/flag was present

  // Raw serialization spans for txid/wtxid computation
  rawHex: string;              // original full hex
  nonWitnessBytes: number;     // size of legacy-serialized tx
  witnessBytes: number;        // total witness data bytes (including marker+flag)
  totalBytes: number;          // full serialized size
}

/**
 * Parse a raw transaction from a hex string.
 */
export function parseTransaction(hex: string): ParsedTransaction {
  const buf = Buffer.from(hex, 'hex');
  if (buf.length < 10) {
    throw new Error('Transaction too short');
  }
  return parseTransactionFromBuffer(new BufferReader(buf), hex);
}

/**
 * Parse a raw transaction from a BufferReader (used for block parsing too).
 * If rawHex is not provided, it will be derived from the reader.
 */
export function parseTransactionFromReader(reader: BufferReader): ParsedTransaction {
  const startOffset = reader.offset;
  const result = parseTransactionFromBuffer(reader);
  return result;
}

function parseTransactionFromBuffer(reader: BufferReader, rawHex?: string): ParsedTransaction {
  const txStart = reader.offset;

  const version = reader.readInt32LE();

  // Check for SegWit marker (0x00) + flag (0x01)
  let segwit = false;
  const markerByte = reader.peek(1)[0];
  if (markerByte === 0x00) {
    // This is the segwit marker
    reader.readUInt8(); // consume marker 0x00
    const flag = reader.readUInt8();
    if (flag === 0x00) {
      throw new Error('Invalid segwit flag: 0x00');
    }
    if (flag !== 0x01) {
      throw new Error(`Unsupported segwit flag: 0x${flag.toString(16).padStart(2, '0')}`);
    }
    segwit = true;
  }

  // Parse inputs
  const inputCount = reader.readCompactSize();
  if (inputCount === 0 && !segwit) {
    throw new Error('Transaction has zero inputs');
  }
  const inputs: TxInput[] = [];
  for (let i = 0; i < inputCount; i++) {
    const txidBytes = reader.readBytes(32);
    // Reverse for display (Bitcoin standard: internal byte order is LE, display is BE)
    const txid = Buffer.from(txidBytes).reverse().toString('hex');
    const vout = reader.readUInt32LE();
    const scriptSigLen = reader.readCompactSize();
    const scriptSig = reader.readBytes(scriptSigLen);
    const sequence = reader.readUInt32LE();
    inputs.push({ txid, vout, scriptSig, sequence, witness: [] });
  }

  // Parse outputs
  const outputCount = reader.readCompactSize();
  const outputs: TxOutput[] = [];
  for (let i = 0; i < outputCount; i++) {
    const value = reader.readUInt64LE();
    const scriptLen = reader.readCompactSize();
    const scriptPubKey = reader.readBytes(scriptLen);
    outputs.push({ value: BigInt(value), scriptPubKey });
  }

  // Parse witness data if segwit
  if (segwit) {
    for (let i = 0; i < inputCount; i++) {
      const stackSize = reader.readCompactSize();
      const witnessItems: Buffer[] = [];
      for (let j = 0; j < stackSize; j++) {
        const itemLen = reader.readCompactSize();
        const item = reader.readBytes(itemLen);
        witnessItems.push(item);
      }
      inputs[i].witness = witnessItems;
    }
  }

  const locktime = reader.readUInt32LE();
  const txEnd = reader.offset;

  // Compute the raw hex if not provided
  const fullHex = rawHex ?? reader.sliceFrom(txStart).toString('hex').slice(0, (txEnd - txStart) * 2);

  // Compute sizes
  const totalBytes = txEnd - txStart;

  // To compute non-witness bytes, we need the legacy serialization size.
  // Legacy serialization = version(4) + varint(inputCount) + inputs + varint(outputCount) + outputs + locktime(4)
  // i.e., totalBytes minus the witness data and the marker+flag bytes.
  let nonWitnessBytes: number;
  let witnessOnlyBytes: number;

  if (segwit) {
    // We need to compute what the legacy-serialized size would be.
    // That's totalBytes minus: marker(1) + flag(1) + all witness data
    // Witness data = for each input: compactSize(stackSize) + for each item: compactSize(len) + data
    let witnessDataSize = 0;
    for (const inp of inputs) {
      witnessDataSize += compactSizeLength(inp.witness.length);
      for (const item of inp.witness) {
        witnessDataSize += compactSizeLength(item.length) + item.length;
      }
    }
    // marker(1) + flag(1) = 2 bytes
    nonWitnessBytes = totalBytes - 2 - witnessDataSize;
    witnessOnlyBytes = 2 + witnessDataSize; // marker + flag + witness stacks
  } else {
    nonWitnessBytes = totalBytes;
    witnessOnlyBytes = 0;
  }

  // Reconstruct raw hex from reader if needed
  let finalHex: string;
  if (rawHex !== undefined) {
    finalHex = rawHex;
  } else {
    // Extract from reader buffer
    const fullBuf = reader.sliceFrom(txStart);
    finalHex = fullBuf.subarray(0, txEnd - txStart).toString('hex');
  }

  return {
    version,
    inputs,
    outputs,
    locktime,
    segwit,
    rawHex: finalHex,
    nonWitnessBytes,
    witnessBytes: witnessOnlyBytes,
    totalBytes,
  };
}

/**
 * Compute the byte length of a CompactSize encoding for a given value.
 */
function compactSizeLength(value: number): number {
  if (value < 0xfd) return 1;
  if (value <= 0xffff) return 3;
  if (value <= 0xffffffff) return 5;
  return 9;
}
