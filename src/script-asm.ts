/**
 * Bitcoin script disassembly: convert raw script bytes to human-readable ASM.
 *
 * Format: space-separated tokens.
 * - OP_0 -> "OP_0"
 * - OP_1..OP_16 -> "OP_1".."OP_16"
 * - Direct pushes 0x01-0x4b -> "OP_PUSHBYTES_<n> <hex>"
 * - OP_PUSHDATA1/2/4 -> "OP_PUSHDATA1 <hex>" etc.
 * - All other opcodes by name
 * - Empty scripts -> ""
 */

// Full Bitcoin opcode table
const OPCODE_NAMES: Record<number, string> = {
  0x00: 'OP_0',
  // 0x01-0x4b are direct pushes, handled separately
  0x4c: 'OP_PUSHDATA1',
  0x4d: 'OP_PUSHDATA2',
  0x4e: 'OP_PUSHDATA4',
  0x4f: 'OP_1NEGATE',
  0x50: 'OP_RESERVED',
  0x51: 'OP_1',
  0x52: 'OP_2',
  0x53: 'OP_3',
  0x54: 'OP_4',
  0x55: 'OP_5',
  0x56: 'OP_6',
  0x57: 'OP_7',
  0x58: 'OP_8',
  0x59: 'OP_9',
  0x5a: 'OP_10',
  0x5b: 'OP_11',
  0x5c: 'OP_12',
  0x5d: 'OP_13',
  0x5e: 'OP_14',
  0x5f: 'OP_15',
  0x60: 'OP_16',
  0x61: 'OP_NOP',
  0x62: 'OP_VER',
  0x63: 'OP_IF',
  0x64: 'OP_NOTIF',
  0x65: 'OP_VERIF',
  0x66: 'OP_VERNOTIF',
  0x67: 'OP_ELSE',
  0x68: 'OP_ENDIF',
  0x69: 'OP_VERIFY',
  0x6a: 'OP_RETURN',
  0x6b: 'OP_TOALTSTACK',
  0x6c: 'OP_FROMALTSTACK',
  0x6d: 'OP_2DROP',
  0x6e: 'OP_2DUP',
  0x6f: 'OP_3DUP',
  0x70: 'OP_2OVER',
  0x71: 'OP_2ROT',
  0x72: 'OP_2SWAP',
  0x73: 'OP_IFDUP',
  0x74: 'OP_DEPTH',
  0x75: 'OP_DROP',
  0x76: 'OP_DUP',
  0x77: 'OP_NIP',
  0x78: 'OP_OVER',
  0x79: 'OP_PICK',
  0x7a: 'OP_ROLL',
  0x7b: 'OP_ROT',
  0x7c: 'OP_SWAP',
  0x7d: 'OP_TUCK',
  0x7e: 'OP_CAT',
  0x7f: 'OP_SUBSTR',
  0x80: 'OP_LEFT',
  0x81: 'OP_RIGHT',
  0x82: 'OP_SIZE',
  0x83: 'OP_INVERT',
  0x84: 'OP_AND',
  0x85: 'OP_OR',
  0x86: 'OP_XOR',
  0x87: 'OP_EQUAL',
  0x88: 'OP_EQUALVERIFY',
  0x89: 'OP_RESERVED1',
  0x8a: 'OP_RESERVED2',
  0x8b: 'OP_1ADD',
  0x8c: 'OP_1SUB',
  0x8d: 'OP_2MUL',
  0x8e: 'OP_2DIV',
  0x8f: 'OP_NEGATE',
  0x90: 'OP_ABS',
  0x91: 'OP_NOT',
  0x92: 'OP_0NOTEQUAL',
  0x93: 'OP_ADD',
  0x94: 'OP_SUB',
  0x95: 'OP_MUL',
  0x96: 'OP_DIV',
  0x97: 'OP_MOD',
  0x98: 'OP_LSHIFT',
  0x99: 'OP_RSHIFT',
  0x9a: 'OP_BOOLAND',
  0x9b: 'OP_BOOLOR',
  0x9c: 'OP_NUMEQUAL',
  0x9d: 'OP_NUMEQUALVERIFY',
  0x9e: 'OP_NUMNOTEQUAL',
  0x9f: 'OP_LESSTHAN',
  0xa0: 'OP_GREATERTHAN',
  0xa1: 'OP_LESSTHANOREQUAL',
  0xa2: 'OP_GREATERTHANOREQUAL',
  0xa3: 'OP_MIN',
  0xa4: 'OP_MAX',
  0xa5: 'OP_WITHIN',
  0xa6: 'OP_RIPEMD160',
  0xa7: 'OP_SHA1',
  0xa8: 'OP_SHA256',
  0xa9: 'OP_HASH160',
  0xaa: 'OP_HASH256',
  0xab: 'OP_CODESEPARATOR',
  0xac: 'OP_CHECKSIG',
  0xad: 'OP_CHECKSIGVERIFY',
  0xae: 'OP_CHECKMULTISIG',
  0xaf: 'OP_CHECKMULTISIGVERIFY',
  0xb0: 'OP_NOP1',
  0xb1: 'OP_CHECKLOCKTIMEVERIFY',
  0xb2: 'OP_CHECKSEQUENCEVERIFY',
  0xb3: 'OP_NOP4',
  0xb4: 'OP_NOP5',
  0xb5: 'OP_NOP6',
  0xb6: 'OP_NOP7',
  0xb7: 'OP_NOP8',
  0xb8: 'OP_NOP9',
  0xb9: 'OP_NOP10',
  0xba: 'OP_CHECKSIGADD',
};

/**
 * Disassemble a raw script into ASM string.
 */
export function disassembleScript(script: Buffer): string {
  if (script.length === 0) return '';

  const tokens: string[] = [];
  let pos = 0;

  while (pos < script.length) {
    const opcode = script[pos];
    pos++;

    if (opcode === 0x00) {
      tokens.push('OP_0');
    } else if (opcode >= 0x01 && opcode <= 0x4b) {
      // Direct push of N bytes
      const n = opcode;
      if (pos + n > script.length) {
        // Truncated push — emit what we can
        const data = script.subarray(pos, script.length).toString('hex');
        tokens.push(`OP_PUSHBYTES_${n} ${data}`);
        pos = script.length;
      } else {
        const data = script.subarray(pos, pos + n).toString('hex');
        tokens.push(`OP_PUSHBYTES_${n} ${data}`);
        pos += n;
      }
    } else if (opcode === 0x4c) {
      // OP_PUSHDATA1: next byte is length
      if (pos >= script.length) break;
      const len = script[pos];
      pos++;
      if (pos + len > script.length) {
        const data = script.subarray(pos, script.length).toString('hex');
        tokens.push(`OP_PUSHDATA1 ${data}`);
        pos = script.length;
      } else {
        const data = script.subarray(pos, pos + len).toString('hex');
        tokens.push(`OP_PUSHDATA1 ${data}`);
        pos += len;
      }
    } else if (opcode === 0x4d) {
      // OP_PUSHDATA2: next 2 bytes are length (LE)
      if (pos + 2 > script.length) break;
      const len = script.readUInt16LE(pos);
      pos += 2;
      if (pos + len > script.length) {
        const data = script.subarray(pos, script.length).toString('hex');
        tokens.push(`OP_PUSHDATA2 ${data}`);
        pos = script.length;
      } else {
        const data = script.subarray(pos, pos + len).toString('hex');
        tokens.push(`OP_PUSHDATA2 ${data}`);
        pos += len;
      }
    } else if (opcode === 0x4e) {
      // OP_PUSHDATA4: next 4 bytes are length (LE)
      if (pos + 4 > script.length) break;
      const len = script.readUInt32LE(pos);
      pos += 4;
      if (pos + len > script.length) {
        const data = script.subarray(pos, script.length).toString('hex');
        tokens.push(`OP_PUSHDATA4 ${data}`);
        pos = script.length;
      } else {
        const data = script.subarray(pos, pos + len).toString('hex');
        tokens.push(`OP_PUSHDATA4 ${data}`);
        pos += len;
      }
    } else if (OPCODE_NAMES[opcode]) {
      tokens.push(OPCODE_NAMES[opcode]);
    } else {
      tokens.push(`OP_UNKNOWN_<0x${opcode.toString(16).padStart(2, '0')}>`);
    }
  }

  return tokens.join(' ');
}

/**
 * Parse the data pushes after OP_RETURN in a script.
 * Returns concatenated data from all pushes after OP_RETURN.
 */
export function parseOpReturnData(script: Buffer): Buffer {
  if (script.length === 0 || script[0] !== 0x6a) {
    return Buffer.alloc(0);
  }

  const dataParts: Buffer[] = [];
  let pos = 1; // skip OP_RETURN

  while (pos < script.length) {
    const opcode = script[pos];
    pos++;

    if (opcode >= 0x01 && opcode <= 0x4b) {
      // Direct push
      const n = opcode;
      if (pos + n > script.length) break;
      dataParts.push(script.subarray(pos, pos + n));
      pos += n;
    } else if (opcode === 0x4c) {
      // OP_PUSHDATA1
      if (pos >= script.length) break;
      const len = script[pos];
      pos++;
      if (pos + len > script.length) break;
      dataParts.push(script.subarray(pos, pos + len));
      pos += len;
    } else if (opcode === 0x4d) {
      // OP_PUSHDATA2
      if (pos + 2 > script.length) break;
      const len = script.readUInt16LE(pos);
      pos += 2;
      if (pos + len > script.length) break;
      dataParts.push(script.subarray(pos, pos + len));
      pos += len;
    } else if (opcode === 0x4e) {
      // OP_PUSHDATA4
      if (pos + 4 > script.length) break;
      const len = script.readUInt32LE(pos);
      pos += 4;
      if (pos + len > script.length) break;
      dataParts.push(script.subarray(pos, pos + len));
      pos += len;
    } else if (opcode === 0x00) {
      // OP_0 pushes empty bytes — contributes nothing to data
      dataParts.push(Buffer.alloc(0));
    } else {
      // Other opcodes after OP_RETURN — stop parsing data
      // (OP_RETURN makes the rest non-standard, but we still try to parse pushes)
      break;
    }
  }

  return Buffer.concat(dataParts);
}

/**
 * Detect OP_RETURN protocol from the data hex.
 */
export function detectOpReturnProtocol(dataHex: string): string {
  if (dataHex.startsWith('6f6d6e69')) return 'omni';
  if (dataHex.startsWith('0109f91102')) return 'opentimestamps';
  return 'unknown';
}
