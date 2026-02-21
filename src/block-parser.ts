/**
 * Block parsing mode: parse Bitcoin Core blk*.dat + rev*.dat + xor.dat files.
 * Full implementation in Phase 7. This is the interface stub.
 */
import { readFileSync } from 'fs';
import { createHash } from 'crypto';
import { BufferReader } from './buffer-reader.js';
import { parseTransaction, type ParsedTransaction } from './tx-parser.js';
import { computeTxid, computeWtxid, buildLegacySerialization, encodeCompactSize } from './tx-id.js';
import { computeTxSize, computeSegwitSavings } from './tx-weight.js';
import { classifyOutputScript, classifyInputScript } from './script-classify.js';
import { disassembleScript, parseOpReturnData, detectOpReturnProtocol } from './script-asm.js';
import type { TxReport, AnalyzedVin, AnalyzedVout, Warning } from './tx-analyzer.js';

function sha256(data: Buffer): Buffer {
  return createHash('sha256').update(data).digest();
}

function sha256d(data: Buffer): Buffer {
  return sha256(sha256(data));
}

export interface BlockReport {
  ok: true;
  mode: 'block';
  block_header: {
    version: number;
    prev_block_hash: string;
    merkle_root: string;
    merkle_root_valid: boolean;
    timestamp: number;
    bits: string;
    nonce: number;
    block_hash: string;
  };
  tx_count: number;
  coinbase: {
    bip34_height: number;
    coinbase_script_hex: string;
    total_output_sats: number;
  };
  transactions: TxReport[];
  block_stats: {
    total_fees_sats: number;
    total_weight: number;
    avg_fee_rate_sat_vb: number;
    script_type_summary: Record<string, number>;
  };
}

export interface BlockErrorReport {
  ok: false;
  error: {
    code: string;
    message: string;
  };
}

export type BlockResult = BlockReport | BlockErrorReport;

/**
 * Read and XOR-decode a file using the given XOR key.
 */
function xorDecode(data: Buffer, xorKey: Buffer): Buffer {
  if (xorKey.length === 0 || xorKey.every(b => b === 0)) {
    return data;
  }
  const result = Buffer.alloc(data.length);
  for (let i = 0; i < data.length; i++) {
    result[i] = data[i] ^ xorKey[i % xorKey.length];
  }
  return result;
}

/**
 * Read a Bitcoin Core CompactSize from a reader (used in undo data).
 */
function readCompactSizeFromReader(reader: BufferReader): number {
  return reader.readCompactSize();
}

/**
 * Read a Bitcoin Core compressed amount (variable-length encoding used in undo data).
 * This is NOT the same as CompactSize. Bitcoin Core uses a custom compression
 * for satoshi amounts in its undo data.
 */
/**
 * Decompress a Bitcoin Core compressed amount.
 * Matches CTxOutCompressor::DecompressAmount from Bitcoin Core compress.cpp.
 */
function decompressAmount(x: bigint): bigint {
  if (x === 0n) return 0n;
  let xm = x - 1n;
  const e = Number(xm % 10n);
  xm = xm / 10n;
  let n: bigint;
  if (e < 9) {
    const d = Number(xm % 9n) + 1;
    xm = xm / 9n;
    n = xm * 10n + BigInt(d);
  } else {
    n = xm + 1n;
  }
  for (let i = 0; i < e; i++) {
    n *= 10n;
  }
  return n;
}

/**
 * Read a compressed varint (Bitcoin Core's serialization for amounts in undo data).
 * This reads a variable-length integer where each byte's high bit indicates continuation.
 */
function readCompressedVarInt(reader: BufferReader): bigint {
  let n = 0n;
  let shift = 0;
  while (true) {
    const b = reader.readUInt8();
    n |= BigInt(b & 0x7f) << BigInt(shift);
    if ((b & 0x80) === 0) {
      return n;
    }
    n += 1n << BigInt(shift + 7);
    shift += 7;
  }
}

/**
 * Decompress a script from Bitcoin Core undo data.
 * nSize determines the type:
 *   0 -> P2PKH (20-byte hash from data, expand to full scriptPubKey)
 *   1 -> P2SH (20-byte hash from data, expand to full scriptPubKey)
 *   2,3 -> compressed P2PK (33-byte compressed pubkey, expand to P2PK)
 *   4,5 -> compressed P2PK (33-byte compressed pubkey with different parity)
 *   >= 6 -> raw script, length = nSize - 6
 */
function decompressScript(nSize: number, reader: BufferReader): Buffer {
  if (nSize === 0) {
    // P2PKH
    const hash = reader.readBytes(20);
    // OP_DUP OP_HASH160 OP_PUSHBYTES_20 <hash> OP_EQUALVERIFY OP_CHECKSIG
    return Buffer.concat([
      Buffer.from([0x76, 0xa9, 0x14]),
      hash,
      Buffer.from([0x88, 0xac]),
    ]);
  }
  if (nSize === 1) {
    // P2SH
    const hash = reader.readBytes(20);
    // OP_HASH160 OP_PUSHBYTES_20 <hash> OP_EQUAL
    return Buffer.concat([
      Buffer.from([0xa9, 0x14]),
      hash,
      Buffer.from([0x87]),
    ]);
  }
  if (nSize === 2 || nSize === 3) {
    // Compressed public key (33 bytes)
    const compressed = Buffer.alloc(33);
    compressed[0] = nSize; // 0x02 or 0x03
    const keyData = reader.readBytes(32);
    keyData.copy(compressed, 1);
    // P2PK: OP_PUSHBYTES_33 <pubkey> OP_CHECKSIG
    return Buffer.concat([
      Buffer.from([0x21]),
      compressed,
      Buffer.from([0xac]),
    ]);
  }
  if (nSize === 4 || nSize === 5) {
    // Compressed public key (33 bytes, different parity)
    const compressed = Buffer.alloc(33);
    compressed[0] = nSize - 2; // 4->0x02, 5->0x03
    const keyData = reader.readBytes(32);
    keyData.copy(compressed, 1);
    // P2PK: OP_PUSHBYTES_33 <pubkey> OP_CHECKSIG
    return Buffer.concat([
      Buffer.from([0x21]),
      compressed,
      Buffer.from([0xac]),
    ]);
  }
  // nSize >= 6: raw script, length = nSize - 6
  const scriptLen = nSize - 6;
  return reader.readBytes(scriptLen);
}

/**
 * Parse a block header from a BufferReader.
 */
function parseBlockHeader(reader: BufferReader): {
  version: number;
  prevBlockHash: string;
  merkleRoot: string;
  timestamp: number;
  bits: string;
  nonce: number;
  headerBytes: Buffer;
} {
  const headerStart = reader.offset;
  const version = reader.readInt32LE();
  const prevBlockHashRaw = reader.readBytes(32);
  const prevBlockHash = Buffer.from(prevBlockHashRaw).reverse().toString('hex');
  const merkleRootRaw = reader.readBytes(32);
  const merkleRoot = Buffer.from(merkleRootRaw).reverse().toString('hex');
  const timestamp = reader.readUInt32LE();
  const bitsRaw = reader.readBytes(4);
  const bits = Buffer.from(bitsRaw).reverse().toString('hex');
  const nonce = reader.readUInt32LE();
  const headerBytes = reader.sliceFrom(headerStart);

  return { version, prevBlockHash, merkleRoot, timestamp, bits, nonce, headerBytes };
}

/**
 * Compute merkle root from a list of txids (in internal byte order).
 */
function computeMerkleRoot(txids: Buffer[]): Buffer {
  if (txids.length === 0) throw new Error('No transactions for merkle root');

  let level = txids.map(t => Buffer.from(t));

  while (level.length > 1) {
    const nextLevel: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i]; // duplicate last if odd
      nextLevel.push(sha256d(Buffer.concat([left, right])));
    }
    level = nextLevel;
  }

  return level[0];
}

/**
 * Decode BIP34 block height from coinbase scriptSig.
 */
function decodeBip34Height(scriptSig: Buffer): number {
  if (scriptSig.length === 0) throw new Error('Empty coinbase scriptSig');

  const sizeOfHeight = scriptSig[0];
  if (sizeOfHeight === 0 || sizeOfHeight > 4) {
    // Might be a non-BIP34 block, try to parse anyway
    if (sizeOfHeight >= 1 && sizeOfHeight <= 0x4b) {
      // It's a push opcode
      if (1 + sizeOfHeight > scriptSig.length) {
        throw new Error('Coinbase scriptSig too short for BIP34 height');
      }
      let height = 0;
      for (let i = 0; i < sizeOfHeight; i++) {
        height |= scriptSig[1 + i] << (8 * i);
      }
      return height;
    }
    throw new Error(`Invalid BIP34 height push size: ${sizeOfHeight}`);
  }

  if (1 + sizeOfHeight > scriptSig.length) {
    throw new Error('Coinbase scriptSig too short for BIP34 height');
  }

  let height = 0;
  for (let i = 0; i < sizeOfHeight; i++) {
    height |= scriptSig[1 + i] << (8 * i);
  }
  return height;
}

/**
 * Analyze a single transaction in block context (with prevout from undo data).
 */
function analyzeBlockTx(
  tx: ParsedTransaction,
  prevoutScripts: Array<{ value: bigint; scriptPubKey: Buffer }> | null, // null for coinbase
  network: string,
): TxReport {
  const txid = computeTxid(tx);
  const wtxid = computeWtxid(tx);
  const sizeInfo = computeTxSize(tx);
  const segwitSavings = computeSegwitSavings(tx);

  let totalInputSats = 0;
  const vin: AnalyzedVin[] = [];
  let prevoutIdx = 0;

  for (const inp of tx.inputs) {
    let prevoutValue = 0;
    let prevoutSpkHex = '';
    let inputType: any = 'unknown';
    let address: string | null = null;
    let prevoutSpk = Buffer.alloc(0);

    if (prevoutScripts) {
      // Non-coinbase
      const po = prevoutScripts[prevoutIdx];
      prevoutValue = Number(po.value);
      prevoutSpk = po.scriptPubKey;
      prevoutSpkHex = po.scriptPubKey.toString('hex');
      totalInputSats += prevoutValue;
      inputType = classifyInputScript(prevoutSpk, inp.scriptSig, inp.witness);
      address = classifyOutputScript(prevoutSpk, network).address;
      prevoutIdx++;
    } else {
      // Coinbase — no prevout
      prevoutValue = 0;
      prevoutSpkHex = '';
    }

    const vinEntry: AnalyzedVin = {
      txid: inp.txid,
      vout: inp.vout,
      sequence: inp.sequence,
      script_sig_hex: inp.scriptSig.toString('hex'),
      script_asm: disassembleScript(inp.scriptSig),
      witness: inp.witness.map(w => w.toString('hex')),
      script_type: inputType,
      address,
      prevout: {
        value_sats: prevoutValue,
        script_pubkey_hex: prevoutSpkHex,
      },
      relative_timelock: parseRelativeTimelockBlock(inp.sequence, tx.version),
    };

    if ((inputType === 'p2wsh' || inputType === 'p2sh-p2wsh') && inp.witness.length > 0) {
      vinEntry.witness_script_asm = disassembleScript(inp.witness[inp.witness.length - 1]);
    }

    vin.push(vinEntry);
  }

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

    if (classification.type === 'op_return') {
      const opReturnData = parseOpReturnData(out.scriptPubKey);
      const dataHex = opReturnData.toString('hex');
      voutEntry.op_return_data_hex = dataHex;
      try {
        const utf8 = opReturnData.toString('utf8');
        const reEncoded = Buffer.from(utf8, 'utf8');
        voutEntry.op_return_data_utf8 = reEncoded.equals(opReturnData) ? utf8 : null;
      } catch {
        voutEntry.op_return_data_utf8 = null;
      }
      voutEntry.op_return_protocol = detectOpReturnProtocol(dataHex);
    }

    vout.push(voutEntry);
  }

  const feeSats = prevoutScripts ? totalInputSats - totalOutputSats : 0;
  const feeRateSatVb = sizeInfo.vbytes > 0
    ? Math.round((feeSats / sizeInfo.vbytes) * 100) / 100
    : 0;

  const rbfSignaling = tx.inputs.some(inp => inp.sequence < 0xfffffffe);
  const locktimeType = parseLocktime(tx.locktime);

  const warnings: Warning[] = [];
  if (feeSats > 1_000_000 || feeRateSatVb > 200) warnings.push({ code: 'HIGH_FEE' });
  if (vout.some(v => v.script_type !== 'op_return' && v.value_sats < 546)) warnings.push({ code: 'DUST_OUTPUT' });
  if (vout.some(v => v.script_type === 'unknown')) warnings.push({ code: 'UNKNOWN_OUTPUT_SCRIPT' });
  if (rbfSignaling) warnings.push({ code: 'RBF_SIGNALING' });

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
 * Validate that the first transaction is a valid coinbase:
 * - Must have exactly one input
 * - Input txid must be all zeros (32 bytes)
 * - Input vout must be 0xFFFFFFFF
 */
function validateCoinbase(tx: ParsedTransaction): void {
  if (tx.inputs.length !== 1) {
    throw new Error(`Coinbase must have exactly 1 input, got ${tx.inputs.length}`);
  }
  const inp = tx.inputs[0];
  if (inp.txid !== '0'.repeat(64)) {
    throw new Error('Coinbase input txid must be all zeros');
  }
  if (inp.vout !== 0xffffffff) {
    throw new Error(`Coinbase input vout must be 0xFFFFFFFF, got 0x${inp.vout.toString(16)}`);
  }
}

function parseLocktime(locktime: number): { type: 'none' | 'block_height' | 'unix_timestamp' } {
  if (locktime === 0) return { type: 'none' };
  if (locktime < 500_000_000) return { type: 'block_height' };
  return { type: 'unix_timestamp' };
}

function parseRelativeTimelockBlock(sequence: number, txVersion: number) {
  if (txVersion < 2 || (sequence & 0x80000000) !== 0) {
    return { enabled: false as const };
  }
  const isTimeBased = (sequence & 0x00400000) !== 0;
  const maskedValue = sequence & 0x0000ffff;
  if (isTimeBased) {
    return { enabled: true as const, type: 'time' as const, value: maskedValue * 512 };
  }
  return { enabled: true as const, type: 'blocks' as const, value: maskedValue };
}

/**
 * Parse undo data for one block from rev reader.
 * Bitcoin Core rev*.dat format per block entry:
 *   - magic(4) + size(4) — same network magic as blk files
 *   - serialized CBlockUndo data
 *   - 32-byte checksum hash
 *
 * CBlockUndo = CompactSize(numTxUndos) + for each tx undo:
 *   CompactSize(numCoins) + for each coin: TxInUndoSerializer data
 *
 * Some rev files omit the magic/size header and store raw undo data directly.
 * We detect and handle both formats.
 */
function parseUndoForBlock(revReader: BufferReader, txCount: number): Array<Array<{ value: bigint; scriptPubKey: Buffer }>> {
  // Read the CBlockUndo: CompactSize(numTxUndos) then each tx's coins
  const undoNumTxs = revReader.readCompactSize();

  const allPrevouts: Array<Array<{ value: bigint; scriptPubKey: Buffer }>> = [];

  for (let i = 0; i < undoNumTxs; i++) {
    const numInputs = revReader.readCompactSize();
    const prevoutData: Array<{ value: bigint; scriptPubKey: Buffer }> = [];
    for (let j = 0; j < numInputs; j++) {
      // Bitcoin Core TxInUndoSerializer format per coin:
      // 1. VARINT(nCode) where nCode = nHeight * 2 + fCoinBase
      const nCode = readCompressedVarInt(revReader);
      const nHeight = Number(nCode >> 1n);
      // 2. If nHeight > 0: VARINT(nVersionDummy) — compatibility field, discarded
      if (nHeight > 0) {
        readCompressedVarInt(revReader); // discard version dummy
      }
      // 3. VARINT(compressedAmount)
      const compressedAmount = readCompressedVarInt(revReader);
      const amount = decompressAmount(compressedAmount);
      // 4. CompressedScript: VARINT(nSize) + data
      const nSize = Number(readCompressedVarInt(revReader));
      const scriptPubKey = decompressScript(nSize, revReader);
      prevoutData.push({ value: amount, scriptPubKey });
    }
    allPrevouts.push(prevoutData);
  }

  return allPrevouts;
}

/**
 * Advance the rev reader past a block's undo entry, handling both:
 * 1. magic(4) + size(4) header format (same as blk files)
 * 2. Raw undo data without headers
 *
 * Returns a BufferReader positioned at the start of the CBlockUndo data.
 */
function readRevBlockEntry(revReader: BufferReader): void {
  // Check if rev file uses magic+size headers (same magic as mainnet blocks)
  if (revReader.remaining >= 8) {
    const peekMagic = revReader.peek(4).readUInt32LE(0);
    if (peekMagic === 0xd9b4bef9) {
      // Has magic + size header — skip them
      revReader.skip(4); // magic
      revReader.skip(4); // size
      return;
    }
  }
  // No header — data starts immediately
}

/**
 * Skip the 32-byte checksum at the end of a rev block entry (if present).
 * Bitcoin Core appends SHA256d(prev_block_hash + undo_data) after each CBlockUndo.
 */
function skipRevChecksum(revReader: BufferReader): void {
  if (revReader.remaining >= 32) {
    revReader.skip(32);
  }
}

/**
 * Main entry: analyze all blocks in a blk*.dat file with undo data.
 */
export function analyzeBlock(blkPath: string, revPath: string, xorPath: string): BlockResult[] {
  const xorKey = readFileSync(xorPath);
  const blkRaw = readFileSync(blkPath);
  const revRaw = readFileSync(revPath);

  const blkData = xorDecode(blkRaw, xorKey);
  const revData = xorDecode(revRaw, xorKey);

  const blkReader = new BufferReader(blkData);
  const revReader = new BufferReader(revData);

  // Detect if rev file uses magic+size headers
  const revHasMagicHeaders = revData.length >= 4 && revData.readUInt32LE(0) === 0xd9b4bef9;

  const results: BlockResult[] = [];

  while (blkReader.remaining >= 8) {
    // Each block is prefixed with: magic(4) + size(4)
    const magic = blkReader.readUInt32LE();
    if (magic !== 0xd9b4bef9) {
      // May have reached end padding (zeros)
      if (magic === 0) break;
      throw new Error(`Invalid block magic: 0x${magic.toString(16)}`);
    }
    const blockSize = blkReader.readUInt32LE();
    const blockStart = blkReader.offset;

    try {
      // Parse header
      const header = parseBlockHeader(blkReader);
      const blockHash = Buffer.from(sha256d(header.headerBytes)).reverse().toString('hex');

      // Parse transactions
      const txCount = blkReader.readCompactSize();
      const parsedTxs: ParsedTransaction[] = [];

      for (let i = 0; i < txCount; i++) {
        const tx = parseTransactionFromBlockReader(blkReader);
        parsedTxs.push(tx);
      }

      // Validate coinbase (first tx)
      validateCoinbase(parsedTxs[0]);

      // Compute txids in internal byte order for merkle root
      const txidsInternal: Buffer[] = parsedTxs.map(tx => {
        const legacyBytes = buildLegacySerialization(tx);
        return sha256d(legacyBytes);
      });

      const computedMerkleRoot = computeMerkleRoot(txidsInternal);
      const computedMerkleRootHex = Buffer.from(computedMerkleRoot).reverse().toString('hex');
      const merkleRootValid = computedMerkleRootHex === header.merkleRoot;

      if (!merkleRootValid) {
        results.push({
          ok: false,
          error: {
            code: 'INVALID_MERKLE_ROOT',
            message: `Computed merkle root ${computedMerkleRootHex} does not match header ${header.merkleRoot}`,
          },
        });
        // Still need to advance rev reader past this block's undo data
        if (revReader.remaining > 0) {
          readRevBlockEntry(revReader);
          try {
            parseUndoForBlock(revReader, txCount);
            skipRevChecksum(revReader);
          } catch { /* best effort skip */ }
        }
        continue;
      }

      // Parse undo data for this block
      readRevBlockEntry(revReader);
      const undoStartPos = revReader.offset;
      const allPrevouts = parseUndoForBlock(revReader, txCount);
      skipRevChecksum(revReader);
      const txReports: TxReport[] = [];
      let totalFees = 0;
      let totalWeight = 0;
      const scriptTypeSummary: Record<string, number> = {};

      // Process coinbase tx first
      const coinbaseTx = parsedTxs[0];
      const coinbaseReport = analyzeBlockTx(coinbaseTx, null, 'mainnet');
      txReports.push(coinbaseReport);
      totalWeight += coinbaseReport.weight;

      // Coinbase info
      const coinbaseInput = coinbaseTx.inputs[0];
      let bip34Height = 0;
      try {
        bip34Height = decodeBip34Height(coinbaseInput.scriptSig);
      } catch {
        // Pre-BIP34 blocks might not have this
      }

      let coinbaseTotalOutputSats = 0;
      for (const out of coinbaseTx.outputs) {
        coinbaseTotalOutputSats += Number(out.value);
      }

      // Process non-coinbase transactions using undo data from allPrevouts
      for (let i = 1; i < parsedTxs.length; i++) {
        const tx = parsedTxs[i];
        const prevoutData = allPrevouts[i - 1]; // allPrevouts is indexed from 0 for non-coinbase txs

        const txReport = analyzeBlockTx(tx, prevoutData, 'mainnet');
        txReports.push(txReport);
        totalFees += txReport.fee_sats;
        totalWeight += txReport.weight;
      }

      // Script type summary across all outputs
      for (const txr of txReports) {
        for (const v of txr.vout) {
          scriptTypeSummary[v.script_type] = (scriptTypeSummary[v.script_type] || 0) + 1;
        }
      }

      const totalVbytes = txReports.reduce((sum, t) => sum + t.vbytes, 0);
      const avgFeeRate = totalVbytes > 0
        ? Math.round((totalFees / totalVbytes) * 100) / 100
        : 0;

      results.push({
        ok: true,
        mode: 'block',
        block_header: {
          version: header.version,
          prev_block_hash: header.prevBlockHash,
          merkle_root: header.merkleRoot,
          merkle_root_valid: merkleRootValid,
          timestamp: header.timestamp,
          bits: header.bits,
          nonce: header.nonce,
          block_hash: blockHash,
        },
        tx_count: txCount,
        coinbase: {
          bip34_height: bip34Height,
          coinbase_script_hex: coinbaseInput.scriptSig.toString('hex'),
          total_output_sats: coinbaseTotalOutputSats,
        },
        transactions: txReports,
        block_stats: {
          total_fees_sats: totalFees,
          total_weight: totalWeight,
          avg_fee_rate_sat_vb: avgFeeRate,
          script_type_summary: scriptTypeSummary,
        },
      });
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      results.push({
        ok: false,
        error: { code: 'BLOCK_PARSE_ERROR', message: msg },
      });
      // Try to advance reader to end of this block
      const consumed = blkReader.offset - blockStart;
      if (consumed < blockSize) {
        blkReader.skip(blockSize - consumed);
      }
    }
  }

  return results;
}

/**
 * Parse a transaction directly from a BufferReader (for block parsing).
 */
function parseTransactionFromBlockReader(reader: BufferReader): ParsedTransaction {
  const txStart = reader.offset;
  const version = reader.readInt32LE();

  let segwit = false;
  const markerByte = reader.peek(1)[0];
  if (markerByte === 0x00) {
    reader.readUInt8(); // marker
    const flag = reader.readUInt8();
    if (flag !== 0x01) throw new Error(`Invalid segwit flag: ${flag}`);
    segwit = true;
  }

  const inputCount = reader.readCompactSize();
  const inputs: Array<{
    txid: string;
    vout: number;
    scriptSig: Buffer;
    sequence: number;
    witness: Buffer[];
  }> = [];

  for (let i = 0; i < inputCount; i++) {
    const txidBytes = reader.readBytes(32);
    const txid = Buffer.from(txidBytes).reverse().toString('hex');
    const vout = reader.readUInt32LE();
    const scriptSigLen = reader.readCompactSize();
    const scriptSig = reader.readBytes(scriptSigLen);
    const sequence = reader.readUInt32LE();
    inputs.push({ txid, vout, scriptSig, sequence, witness: [] });
  }

  const outputCount = reader.readCompactSize();
  const outputs: Array<{ value: bigint; scriptPubKey: Buffer }> = [];

  for (let i = 0; i < outputCount; i++) {
    const value = reader.readUInt64LE();
    const scriptLen = reader.readCompactSize();
    const scriptPubKey = reader.readBytes(scriptLen);
    outputs.push({ value: BigInt(value), scriptPubKey });
  }

  if (segwit) {
    for (let i = 0; i < inputCount; i++) {
      const stackSize = reader.readCompactSize();
      const witnessItems: Buffer[] = [];
      for (let j = 0; j < stackSize; j++) {
        const itemLen = reader.readCompactSize();
        witnessItems.push(reader.readBytes(itemLen));
      }
      inputs[i].witness = witnessItems;
    }
  }

  const locktime = reader.readUInt32LE();
  const txEnd = reader.offset;
  const totalBytes = txEnd - txStart;
  const rawHex = reader.sliceFrom(txStart).subarray(0, totalBytes).toString('hex');

  // Compute witness vs non-witness bytes
  let nonWitnessBytes: number;
  let witnessOnlyBytes: number;

  if (segwit) {
    let witnessDataSize = 0;
    for (const inp of inputs) {
      witnessDataSize += compactSizeLength(inp.witness.length);
      for (const item of inp.witness) {
        witnessDataSize += compactSizeLength(item.length) + item.length;
      }
    }
    nonWitnessBytes = totalBytes - 2 - witnessDataSize;
    witnessOnlyBytes = 2 + witnessDataSize;
  } else {
    nonWitnessBytes = totalBytes;
    witnessOnlyBytes = 0;
  }

  return {
    version,
    inputs,
    outputs,
    locktime,
    segwit,
    rawHex,
    nonWitnessBytes,
    witnessBytes: witnessOnlyBytes,
    totalBytes,
  };
}

function compactSizeLength(value: number): number {
  if (value < 0xfd) return 1;
  if (value <= 0xffff) return 3;
  if (value <= 0xffffffff) return 5;
  return 9;
}

export { decodeBip34Height, computeMerkleRoot, xorDecode, decompressAmount, decompressScript, readCompressedVarInt };
