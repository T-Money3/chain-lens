/**
 * Classify Bitcoin output scripts (scriptPubKey) into standard types
 * and derive addresses for known types.
 */

export type OutputScriptType = 'p2pkh' | 'p2sh' | 'p2wpkh' | 'p2wsh' | 'p2tr' | 'op_return' | 'unknown';

export type InputScriptType =
  | 'p2pkh'
  | 'p2sh-p2wpkh'
  | 'p2sh-p2wsh'
  | 'p2wpkh'
  | 'p2wsh'
  | 'p2tr_keypath'
  | 'p2tr_scriptpath'
  | 'unknown';

export interface ScriptClassification {
  type: OutputScriptType;
  address: string | null;
}

/**
 * Classify a scriptPubKey and derive address.
 *
 * Pattern matching:
 *   P2PKH:  OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG  (25 bytes)
 *   P2SH:   OP_HASH160 <20 bytes> OP_EQUAL  (23 bytes)
 *   P2WPKH: OP_0 <20 bytes>  (22 bytes)
 *   P2WSH:  OP_0 <32 bytes>  (34 bytes)
 *   P2TR:   OP_1 <32 bytes>  (34 bytes)
 *   OP_RETURN: OP_RETURN ...
 */
export function classifyOutputScript(scriptPubKey: Buffer, network: string = 'mainnet'): ScriptClassification {
  const len = scriptPubKey.length;

  // OP_RETURN (0x6a)
  if (len >= 1 && scriptPubKey[0] === 0x6a) {
    return { type: 'op_return', address: null };
  }

  // P2PKH: 76 a9 14 <20 bytes> 88 ac  (25 bytes total)
  if (len === 25 &&
      scriptPubKey[0] === 0x76 &&  // OP_DUP
      scriptPubKey[1] === 0xa9 &&  // OP_HASH160
      scriptPubKey[2] === 0x14 &&  // push 20 bytes
      scriptPubKey[23] === 0x88 && // OP_EQUALVERIFY
      scriptPubKey[24] === 0xac) { // OP_CHECKSIG
    const hash = scriptPubKey.subarray(3, 23);
    const address = encodeBase58Check(network === 'mainnet' ? 0x00 : 0x6f, hash);
    return { type: 'p2pkh', address };
  }

  // P2SH: a9 14 <20 bytes> 87  (23 bytes total)
  if (len === 23 &&
      scriptPubKey[0] === 0xa9 &&  // OP_HASH160
      scriptPubKey[1] === 0x14 &&  // push 20 bytes
      scriptPubKey[22] === 0x87) { // OP_EQUAL
    const hash = scriptPubKey.subarray(2, 22);
    const address = encodeBase58Check(network === 'mainnet' ? 0x05 : 0xc4, hash);
    return { type: 'p2sh', address };
  }

  // P2WPKH: 00 14 <20 bytes>  (22 bytes total)
  if (len === 22 &&
      scriptPubKey[0] === 0x00 &&  // OP_0
      scriptPubKey[1] === 0x14) {  // push 20 bytes
    const hash = scriptPubKey.subarray(2, 22);
    const hrp = network === 'mainnet' ? 'bc' : 'tb';
    const address = encodeBech32(hrp, 0, hash);
    return { type: 'p2wpkh', address };
  }

  // P2WSH: 00 20 <32 bytes>  (34 bytes total)
  if (len === 34 &&
      scriptPubKey[0] === 0x00 &&  // OP_0
      scriptPubKey[1] === 0x20) {  // push 32 bytes
    const hash = scriptPubKey.subarray(2, 34);
    const hrp = network === 'mainnet' ? 'bc' : 'tb';
    const address = encodeBech32(hrp, 0, hash);
    return { type: 'p2wsh', address };
  }

  // P2TR: 51 20 <32 bytes>  (34 bytes total)
  if (len === 34 &&
      scriptPubKey[0] === 0x51 &&  // OP_1
      scriptPubKey[1] === 0x20) {  // push 32 bytes
    const pubkey = scriptPubKey.subarray(2, 34);
    const hrp = network === 'mainnet' ? 'bc' : 'tb';
    const address = encodeBech32m(hrp, 1, pubkey);
    return { type: 'p2tr', address };
  }

  return { type: 'unknown', address: null };
}

/**
 * Classify an input's spend type based on the prevout scriptPubKey,
 * the scriptSig, and the witness stack.
 */
export function classifyInputScript(
  prevoutScriptPubKey: Buffer,
  scriptSig: Buffer,
  witness: Buffer[]
): InputScriptType {
  const spkType = classifyOutputScript(prevoutScriptPubKey).type;

  if (spkType === 'p2pkh') return 'p2pkh';
  if (spkType === 'p2wpkh') return 'p2wpkh';
  if (spkType === 'p2wsh') return 'p2wsh';

  if (spkType === 'p2tr') {
    // BIP341 witness structure:
    //   Keypath: [signature] (1 item, 64 or 65 bytes)
    //   Scriptpath: [script_args..., script, control_block]
    //   Scriptpath with annex: [script_args..., script, control_block, annex]
    //     where annex starts with 0x50

    if (witness.length === 0) return 'p2tr_keypath';

    // Check for annex: if witness has >= 2 items and last starts with 0x50
    let effectiveWitness = witness;
    if (witness.length >= 2 && witness[witness.length - 1].length > 0 && witness[witness.length - 1][0] === 0x50) {
      // Last item is an annex — strip it for classification
      effectiveWitness = witness.slice(0, -1);
    }

    // After stripping annex: 1 item = keypath, >= 2 items = scriptpath
    if (effectiveWitness.length === 1) {
      return 'p2tr_keypath';
    }

    // Check control block (last item of effective witness)
    const controlBlock = effectiveWitness[effectiveWitness.length - 1];
    // Control block: first byte = (leaf_version & 0xfe) | parity_bit
    // Standard tapscript leaf version is 0xc0, so first byte is 0xc0 or 0xc1.
    // For future-proofing, accept any byte with high bit set and bit 1 clear
    // (BIP341: valid control block versions have low bit as parity).
    // But per spec, we specifically check 0xc0/0xc1.
    if (controlBlock.length >= 33 && (controlBlock[0] === 0xc0 || controlBlock[0] === 0xc1)) {
      return 'p2tr_scriptpath';
    }

    // If we get here with >= 2 items but no valid control block,
    // it's still a scriptpath spend (perhaps with a different leaf version)
    if (effectiveWitness.length >= 2) {
      return 'p2tr_scriptpath';
    }

    return 'p2tr_keypath';
  }

  if (spkType === 'p2sh') {
    // Check for nested segwit: the scriptSig should push a single item that is
    // a witness program.
    if (scriptSig.length > 0) {
      // Parse the redeemScript from scriptSig
      const redeemScript = extractPushedData(scriptSig);
      if (redeemScript) {
        // P2SH-P2WPKH: redeemScript is OP_0 <20 bytes> (22 bytes)
        if (redeemScript.length === 22 &&
            redeemScript[0] === 0x00 &&
            redeemScript[1] === 0x14) {
          return 'p2sh-p2wpkh';
        }
        // P2SH-P2WSH: redeemScript is OP_0 <32 bytes> (34 bytes)
        if (redeemScript.length === 34 &&
            redeemScript[0] === 0x00 &&
            redeemScript[1] === 0x20) {
          return 'p2sh-p2wsh';
        }
      }
    }
    return 'unknown';
  }

  return 'unknown';
}

/**
 * Extract the last pushed data item from a scriptSig.
 * For P2SH, the last push in scriptSig is the redeemScript.
 */
function extractPushedData(scriptSig: Buffer): Buffer | null {
  let pos = 0;
  let lastData: Buffer | null = null;

  while (pos < scriptSig.length) {
    const opcode = scriptSig[pos];
    pos++;

    if (opcode >= 0x01 && opcode <= 0x4b) {
      // Direct push
      if (pos + opcode > scriptSig.length) return null;
      lastData = scriptSig.subarray(pos, pos + opcode);
      pos += opcode;
    } else if (opcode === 0x4c) {
      // OP_PUSHDATA1
      if (pos >= scriptSig.length) return null;
      const len = scriptSig[pos];
      pos++;
      if (pos + len > scriptSig.length) return null;
      lastData = scriptSig.subarray(pos, pos + len);
      pos += len;
    } else if (opcode === 0x4d) {
      // OP_PUSHDATA2
      if (pos + 2 > scriptSig.length) return null;
      const len = scriptSig.readUInt16LE(pos);
      pos += 2;
      if (pos + len > scriptSig.length) return null;
      lastData = scriptSig.subarray(pos, pos + len);
      pos += len;
    } else if (opcode === 0x4e) {
      // OP_PUSHDATA4
      if (pos + 4 > scriptSig.length) return null;
      const len = scriptSig.readUInt32LE(pos);
      pos += 4;
      if (pos + len > scriptSig.length) return null;
      lastData = scriptSig.subarray(pos, pos + len);
      pos += len;
    } else if (opcode === 0x00) {
      // OP_0 pushes empty
      lastData = Buffer.alloc(0);
    } else {
      // Other opcodes (OP_1-OP_16, etc) - skip
      // For our purpose, we just continue
    }
  }

  return lastData;
}

// ─── Address encoding helpers ───────────────────────────────────────

import { createHash } from 'crypto';

function sha256(data: Buffer): Buffer {
  return createHash('sha256').update(data).digest();
}

/**
 * Base58Check encoding for P2PKH and P2SH addresses.
 */
function encodeBase58Check(version: number, payload: Buffer): string {
  const versionedPayload = Buffer.concat([Buffer.from([version]), payload]);
  const checksum = sha256(sha256(versionedPayload)).subarray(0, 4);
  const full = Buffer.concat([versionedPayload, checksum]);
  return encodeBase58(full);
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function encodeBase58(buffer: Buffer): string {
  // Count leading zeros
  let leadingZeros = 0;
  for (let i = 0; i < buffer.length; i++) {
    if (buffer[i] !== 0) break;
    leadingZeros++;
  }

  // Convert to big integer
  let num = BigInt('0x' + buffer.toString('hex'));
  const chars: string[] = [];
  while (num > 0n) {
    const remainder = Number(num % 58n);
    chars.unshift(BASE58_ALPHABET[remainder]);
    num = num / 58n;
  }

  // Add leading '1's for each leading zero byte
  for (let i = 0; i < leadingZeros; i++) {
    chars.unshift('1');
  }

  return chars.join('');
}

/**
 * Bech32 encoding for SegWit v0 addresses (P2WPKH, P2WSH).
 */
function encodeBech32(hrp: string, witnessVersion: number, data: Buffer): string {
  const words = convertBits(data, 8, 5, true);
  if (!words) throw new Error('Failed to convert bits for bech32');
  const fullWords = [witnessVersion, ...words];
  return bech32Encode(hrp, fullWords, 'bech32');
}

/**
 * Bech32m encoding for SegWit v1+ addresses (P2TR).
 */
function encodeBech32m(hrp: string, witnessVersion: number, data: Buffer): string {
  const words = convertBits(data, 8, 5, true);
  if (!words) throw new Error('Failed to convert bits for bech32m');
  const fullWords = [witnessVersion, ...words];
  return bech32Encode(hrp, fullWords, 'bech32m');
}

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

function bech32Polymod(values: number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((b >>> i) & 1) {
        chk ^= GEN[i];
      }
    }
  }
  return chk;
}

function bech32HrpExpand(hrp: string): number[] {
  const ret: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) >> 5);
  }
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) & 31);
  }
  return ret;
}

function bech32CreateChecksum(hrp: string, data: number[], encoding: 'bech32' | 'bech32m'): number[] {
  const encConst = encoding === 'bech32' ? BECH32_CONST : BECH32M_CONST;
  const values = bech32HrpExpand(hrp).concat(data).concat([0, 0, 0, 0, 0, 0]);
  const polymod = bech32Polymod(values) ^ encConst;
  const ret: number[] = [];
  for (let i = 0; i < 6; i++) {
    ret.push((polymod >>> (5 * (5 - i))) & 31);
  }
  return ret;
}

function bech32Encode(hrp: string, data: number[], encoding: 'bech32' | 'bech32m'): string {
  const checksum = bech32CreateChecksum(hrp, data, encoding);
  const combined = data.concat(checksum);
  let ret = hrp + '1';
  for (const d of combined) {
    ret += BECH32_CHARSET[d];
  }
  return ret;
}

function convertBits(data: Buffer, fromBits: number, toBits: number, pad: boolean): number[] | null {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << toBits) - 1;
  const ret: number[] = [];

  for (let i = 0; i < data.length; i++) {
    const value = data[i];
    if (value < 0 || value >> fromBits !== 0) return null;
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }

  if (pad) {
    if (bits > 0) {
      ret.push((acc << (toBits - bits)) & maxv);
    }
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    return null;
  }

  return ret;
}
