import { describe, it, expect } from 'vitest';
import { classifyOutputScript, classifyInputScript } from '../src/script-classify.js';
import { disassembleScript, parseOpReturnData, detectOpReturnProtocol } from '../src/script-asm.js';

describe('Output script classification', () => {
  it('should classify P2PKH', () => {
    // OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    const script = Buffer.from('76a91489abcdef0123456789abcdef0123456789abcdef88ac', 'hex');
    const result = classifyOutputScript(script);
    expect(result.type).toBe('p2pkh');
    expect(result.address).toBeTruthy();
    expect(result.address!.startsWith('1')).toBe(true);
  });

  it('should classify P2SH', () => {
    // OP_HASH160 <20 bytes> OP_EQUAL
    const script = Buffer.from('a91489abcdef0123456789abcdef0123456789abcdef87', 'hex');
    const result = classifyOutputScript(script);
    expect(result.type).toBe('p2sh');
    expect(result.address).toBeTruthy();
    expect(result.address!.startsWith('3')).toBe(true);
  });

  it('should classify P2WPKH', () => {
    // OP_0 <20 bytes>
    const script = Buffer.from('001489abcdef0123456789abcdef0123456789abcdef', 'hex');
    const result = classifyOutputScript(script);
    expect(result.type).toBe('p2wpkh');
    expect(result.address).toBeTruthy();
    expect(result.address!.startsWith('bc1q')).toBe(true);
  });

  it('should classify P2WSH', () => {
    // OP_0 <32 bytes>
    const script = Buffer.from('002089abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 'hex');
    const result = classifyOutputScript(script);
    expect(result.type).toBe('p2wsh');
    expect(result.address).toBeTruthy();
    expect(result.address!.startsWith('bc1q')).toBe(true);
  });

  it('should classify P2TR', () => {
    // OP_1 <32 bytes>
    const script = Buffer.from('512089abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 'hex');
    const result = classifyOutputScript(script);
    expect(result.type).toBe('p2tr');
    expect(result.address).toBeTruthy();
    expect(result.address!.startsWith('bc1p')).toBe(true);
  });

  it('should classify OP_RETURN', () => {
    // OP_RETURN <data>
    const script = Buffer.from('6a08736f622d32303236', 'hex');
    const result = classifyOutputScript(script);
    expect(result.type).toBe('op_return');
    expect(result.address).toBeNull();
  });

  it('should classify bare OP_RETURN', () => {
    const script = Buffer.from('6a', 'hex');
    const result = classifyOutputScript(script);
    expect(result.type).toBe('op_return');
  });

  it('should classify unknown scripts', () => {
    const script = Buffer.from('deadbeef', 'hex');
    const result = classifyOutputScript(script);
    expect(result.type).toBe('unknown');
    expect(result.address).toBeNull();
  });
});

describe('Input script classification', () => {
  it('should classify P2WPKH input', () => {
    const prevoutSpk = Buffer.from('001489abcdef0123456789abcdef0123456789abcdef', 'hex');
    const result = classifyInputScript(prevoutSpk, Buffer.alloc(0), [Buffer.alloc(72), Buffer.alloc(33)]);
    expect(result).toBe('p2wpkh');
  });

  it('should classify P2PKH input', () => {
    const prevoutSpk = Buffer.from('76a91489abcdef0123456789abcdef0123456789abcdef88ac', 'hex');
    const result = classifyInputScript(prevoutSpk, Buffer.alloc(107), []);
    expect(result).toBe('p2pkh');
  });

  it('should classify P2TR keypath input', () => {
    const prevoutSpk = Buffer.from('512089abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 'hex');
    // 1 witness item, 64 bytes = Schnorr sig
    const result = classifyInputScript(prevoutSpk, Buffer.alloc(0), [Buffer.alloc(64)]);
    expect(result).toBe('p2tr_keypath');
  });

  it('should classify P2TR scriptpath input', () => {
    const prevoutSpk = Buffer.from('512089abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 'hex');
    // Multiple witness items, last one starts with 0xc0 (control block)
    const controlBlock = Buffer.alloc(33);
    controlBlock[0] = 0xc0;
    const result = classifyInputScript(prevoutSpk, Buffer.alloc(0), [Buffer.alloc(64), Buffer.from('aa', 'hex'), controlBlock]);
    expect(result).toBe('p2tr_scriptpath');
  });

  it('should classify P2SH-P2WPKH input', () => {
    const prevoutSpk = Buffer.from('a91489abcdef0123456789abcdef0123456789abcdef87', 'hex');
    // scriptSig pushes 22-byte redeemScript: OP_0 <20 bytes>
    const redeemScript = Buffer.from('001489abcdef0123456789abcdef0123456789abcdef', 'hex');
    // ScriptSig = push22 <redeemScript>
    const scriptSig = Buffer.concat([Buffer.from([redeemScript.length]), redeemScript]);
    const result = classifyInputScript(prevoutSpk, scriptSig, [Buffer.alloc(72), Buffer.alloc(33)]);
    expect(result).toBe('p2sh-p2wpkh');
  });

  it('should classify P2SH-P2WSH input', () => {
    const prevoutSpk = Buffer.from('a91489abcdef0123456789abcdef0123456789abcdef87', 'hex');
    // scriptSig pushes 34-byte redeemScript: OP_0 <32 bytes>
    const redeemScript = Buffer.from('002089abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 'hex');
    const scriptSig = Buffer.concat([Buffer.from([redeemScript.length]), redeemScript]);
    const result = classifyInputScript(prevoutSpk, scriptSig, [Buffer.alloc(0), Buffer.alloc(72), Buffer.alloc(100)]);
    expect(result).toBe('p2sh-p2wsh');
  });

  it('should classify P2WSH input', () => {
    const prevoutSpk = Buffer.from('002089abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 'hex');
    const result = classifyInputScript(prevoutSpk, Buffer.alloc(0), [Buffer.alloc(0), Buffer.alloc(72), Buffer.alloc(100)]);
    expect(result).toBe('p2wsh');
  });

  it('should classify P2TR scriptpath with annex', () => {
    const prevoutSpk = Buffer.from('512089abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 'hex');
    // Witness: [script_arg, script, control_block, annex(starts with 0x50)]
    const controlBlock = Buffer.alloc(33);
    controlBlock[0] = 0xc1; // odd parity
    const annex = Buffer.from([0x50, 0xaa, 0xbb]); // starts with 0x50
    const result = classifyInputScript(prevoutSpk, Buffer.alloc(0), [
      Buffer.alloc(64), // script arg
      Buffer.from('aa', 'hex'), // script
      controlBlock,
      annex,
    ]);
    expect(result).toBe('p2tr_scriptpath');
  });

  it('should classify P2TR keypath with 65-byte signature (sighash byte)', () => {
    const prevoutSpk = Buffer.from('512089abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 'hex');
    // 1 witness item, 65 bytes = Schnorr sig + sighash byte
    const result = classifyInputScript(prevoutSpk, Buffer.alloc(0), [Buffer.alloc(65)]);
    expect(result).toBe('p2tr_keypath');
  });

  it('should classify P2TR scriptpath with 2-item witness', () => {
    const prevoutSpk = Buffer.from('512089abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 'hex');
    // 2 items: script + control block
    const controlBlock = Buffer.alloc(33);
    controlBlock[0] = 0xc0;
    const result = classifyInputScript(prevoutSpk, Buffer.alloc(0), [
      Buffer.from('aa', 'hex'), // script
      controlBlock,
    ]);
    expect(result).toBe('p2tr_scriptpath');
  });
});

describe('Script disassembly', () => {
  it('should disassemble P2PKH scriptPubKey', () => {
    const script = Buffer.from('76a91489abcdef0123456789abcdef0123456789abcdef88ac', 'hex');
    const asm = disassembleScript(script);
    expect(asm).toBe('OP_DUP OP_HASH160 OP_PUSHBYTES_20 89abcdef0123456789abcdef0123456789abcdef OP_EQUALVERIFY OP_CHECKSIG');
  });

  it('should disassemble P2WPKH scriptPubKey', () => {
    const script = Buffer.from('001489abcdef0123456789abcdef0123456789abcdef', 'hex');
    const asm = disassembleScript(script);
    expect(asm).toBe('OP_0 OP_PUSHBYTES_20 89abcdef0123456789abcdef0123456789abcdef');
  });

  it('should disassemble P2TR scriptPubKey', () => {
    const script = Buffer.from('5120' + 'ab'.repeat(32), 'hex');
    const asm = disassembleScript(script);
    expect(asm).toBe('OP_1 OP_PUSHBYTES_32 ' + 'ab'.repeat(32));
  });

  it('should disassemble OP_RETURN with data', () => {
    const script = Buffer.from('6a08736f622d32303236', 'hex');
    const asm = disassembleScript(script);
    expect(asm).toBe('OP_RETURN OP_PUSHBYTES_8 736f622d32303236');
  });

  it('should handle empty script', () => {
    const asm = disassembleScript(Buffer.alloc(0));
    expect(asm).toBe('');
  });

  it('should handle OP_PUSHDATA1', () => {
    // OP_RETURN OP_PUSHDATA1 <len=3> <data=aabbcc>
    const script = Buffer.from('6a4c03aabbcc', 'hex');
    const asm = disassembleScript(script);
    expect(asm).toBe('OP_RETURN OP_PUSHDATA1 aabbcc');
  });

  it('should handle unknown opcodes', () => {
    const script = Buffer.from('ff', 'hex');
    const asm = disassembleScript(script);
    expect(asm).toBe('OP_UNKNOWN_<0xff>');
  });

  it('should disassemble multisig-like script', () => {
    // OP_2 <pubkey1(33)> <pubkey2(33)> OP_2 OP_CHECKMULTISIG
    const pk = 'aa'.repeat(33);
    const script = Buffer.from('52' + '21' + pk + '21' + pk + '52ae', 'hex');
    const asm = disassembleScript(script);
    expect(asm).toBe(`OP_2 OP_PUSHBYTES_33 ${pk} OP_PUSHBYTES_33 ${pk} OP_2 OP_CHECKMULTISIG`);
  });
});

describe('OP_RETURN data parsing', () => {
  it('should parse single push OP_RETURN data', () => {
    const script = Buffer.from('6a08736f622d32303236', 'hex');
    const data = parseOpReturnData(script);
    expect(data.toString('hex')).toBe('736f622d32303236');
    expect(data.toString('utf8')).toBe('sob-2026');
  });

  it('should parse OP_RETURN with multiple pushes (concatenated)', () => {
    // OP_RETURN <push 3 bytes "aaa"> <push 3 bytes "bbb">
    const script = Buffer.from('6a03616161036262620000', 'hex');
    const data = parseOpReturnData(script);
    // Should concatenate both pushes
    expect(data.toString('hex')).toContain('616161');
    expect(data.toString('hex')).toContain('626262');
  });

  it('should parse OP_RETURN with OP_PUSHDATA1', () => {
    // OP_RETURN OP_PUSHDATA1 <len=4> <data>
    const script = Buffer.from('6a4c04deadbeef', 'hex');
    const data = parseOpReturnData(script);
    expect(data.toString('hex')).toBe('deadbeef');
  });

  it('should parse bare OP_RETURN (no data)', () => {
    const script = Buffer.from('6a', 'hex');
    const data = parseOpReturnData(script);
    expect(data.toString('hex')).toBe('');
  });

  it('should detect Omni protocol', () => {
    expect(detectOpReturnProtocol('6f6d6e69' + '0000')).toBe('omni');
  });

  it('should detect OpenTimestamps protocol', () => {
    expect(detectOpReturnProtocol('0109f91102' + 'aabb')).toBe('opentimestamps');
  });

  it('should return unknown for other data', () => {
    expect(detectOpReturnProtocol('736f622d32303236')).toBe('unknown');
    expect(detectOpReturnProtocol('')).toBe('unknown');
  });
});
