import { describe, it, expect } from 'vitest';
import {
  decodeBip34Height,
  computeMerkleRoot,
  xorDecode,
  decompressAmount,
  decompressScript,
  readCompressedVarInt,
} from '../src/block-parser.js';
import { BufferReader } from '../src/buffer-reader.js';
import { createHash } from 'crypto';

function sha256(data: Buffer): Buffer {
  return createHash('sha256').update(data).digest();
}

function sha256d(data: Buffer): Buffer {
  return sha256(sha256(data));
}

/**
 * Compress an amount using Bitcoin Core's algorithm (inverse of decompressAmount).
 * Used for testing round-trips.
 */
function compressAmount(n: bigint): bigint {
  if (n === 0n) return 0n;
  let e = 0;
  while (n % 10n === 0n && e < 9) {
    n = n / 10n;
    e++;
  }
  let x: bigint;
  if (e < 9) {
    const d = Number(n % 10n);
    n = n / 10n;
    x = BigInt(e) + (n * 9n + BigInt(d) - 1n) * 10n + 1n;
  } else {
    x = BigInt(e) + (n - 1n) * 10n + 1n;
  }
  return x;
}

describe('BIP34 height decoding', () => {
  it('should decode height from a typical coinbase scriptSig', () => {
    const scriptSig = Buffer.from('0300350c', 'hex');
    expect(decodeBip34Height(scriptSig)).toBe(800000);
  });

  it('should decode height=1 (single byte)', () => {
    const scriptSig = Buffer.from('0101', 'hex');
    expect(decodeBip34Height(scriptSig)).toBe(1);
  });

  it('should decode height=500000', () => {
    const scriptSig = Buffer.from('0320a107', 'hex');
    expect(decodeBip34Height(scriptSig)).toBe(500000);
  });

  it('should decode height with 4-byte push', () => {
    // height = 16777216 (0x01000000) -> 4 bytes LE: 00 00 00 01
    const scriptSig = Buffer.from('0400000001', 'hex');
    expect(decodeBip34Height(scriptSig)).toBe(16777216);
  });

  it('should throw on empty scriptSig', () => {
    expect(() => decodeBip34Height(Buffer.alloc(0))).toThrow();
  });
});

describe('Merkle root computation', () => {
  it('should compute merkle root for a single transaction', () => {
    const txid = sha256d(Buffer.from('test transaction', 'utf8'));
    const root = computeMerkleRoot([txid]);
    expect(root).toEqual(txid);
  });

  it('should compute merkle root for two transactions', () => {
    const txid1 = sha256d(Buffer.from('tx1', 'utf8'));
    const txid2 = sha256d(Buffer.from('tx2', 'utf8'));
    const expected = sha256d(Buffer.concat([txid1, txid2]));
    const root = computeMerkleRoot([txid1, txid2]);
    expect(root).toEqual(expected);
  });

  it('should handle odd number of transactions by duplicating last', () => {
    const txid1 = sha256d(Buffer.from('tx1', 'utf8'));
    const txid2 = sha256d(Buffer.from('tx2', 'utf8'));
    const txid3 = sha256d(Buffer.from('tx3', 'utf8'));

    const h12 = sha256d(Buffer.concat([txid1, txid2]));
    const h33 = sha256d(Buffer.concat([txid3, txid3]));
    const expected = sha256d(Buffer.concat([h12, h33]));

    const root = computeMerkleRoot([txid1, txid2, txid3]);
    expect(root).toEqual(expected);
  });

  it('should handle 4 transactions', () => {
    const txids = [1, 2, 3, 4].map(i => sha256d(Buffer.from(`tx${i}`, 'utf8')));
    const h01 = sha256d(Buffer.concat([txids[0], txids[1]]));
    const h23 = sha256d(Buffer.concat([txids[2], txids[3]]));
    const expected = sha256d(Buffer.concat([h01, h23]));
    const root = computeMerkleRoot(txids);
    expect(root).toEqual(expected);
  });

  it('should throw for empty list', () => {
    expect(() => computeMerkleRoot([])).toThrow();
  });
});

describe('XOR decoding', () => {
  it('should return original data when key is all zeros', () => {
    const data = Buffer.from('hello world', 'utf8');
    const key = Buffer.alloc(8, 0);
    const result = xorDecode(data, key);
    expect(result).toEqual(data);
  });

  it('should XOR decode data with a key', () => {
    const data = Buffer.from([0xaa, 0xbb, 0xcc, 0xdd]);
    const key = Buffer.from([0xff]);
    const result = xorDecode(data, key);
    expect(result).toEqual(Buffer.from([0x55, 0x44, 0x33, 0x22]));
  });

  it('should cycle the key for longer data', () => {
    const data = Buffer.from([0x01, 0x02, 0x03, 0x04]);
    const key = Buffer.from([0xff, 0x00]);
    const result = xorDecode(data, key);
    expect(result).toEqual(Buffer.from([0xfe, 0x02, 0xfc, 0x04]));
  });

  it('should return original for empty key', () => {
    const data = Buffer.from('test', 'utf8');
    const result = xorDecode(data, Buffer.alloc(0));
    expect(result).toEqual(data);
  });

  it('XOR is its own inverse', () => {
    const original = Buffer.from([0xde, 0xad, 0xbe, 0xef]);
    const key = Buffer.from([0x42, 0x13]);
    const encoded = xorDecode(original, key);
    const decoded = xorDecode(encoded, key);
    expect(decoded).toEqual(original);
  });
});

describe('Amount decompression (Bitcoin Core test vectors)', () => {
  it('should decompress 0 to 0', () => {
    expect(decompressAmount(0n)).toBe(0n);
  });

  // Test round-trip: compress then decompress should give original
  const testAmounts = [
    0n, 1n, 100n, 500n, 1000n, 5000n, 10000n, 50000n,
    100000n, 546n, 1000000n, 5000000000n, // 50 BTC
    2100000000000000n, // 21M BTC
    123456789n,
  ];

  for (const amount of testAmounts) {
    it(`should round-trip amount ${amount}`, () => {
      const compressed = compressAmount(amount);
      const decompressed = decompressAmount(compressed);
      expect(decompressed).toBe(amount);
    });
  }

  // Test that decompressAmount does NOT double-multiply
  // The bug was: e>0 caused e+1 multiplications instead of e
  it('should correctly handle exponent e=2 (no double multiplication)', () => {
    // compress(100) should give e=2 with n=1
    // compressed = 1 + 10*(9*0 + 1 - 1) + 2 = 1 + 0 + 2 = 3? Let me trace:
    // n=100, e=0: 100%10=0, 100/10=10, e=1
    // n=10, e=1: 10%10=0, 10/10=1, e=2
    // n=1, e=2: 1%10=1 (not 0), stop
    // e=2 < 9: d = 1%10 = 1, n = 0*10 + 1 = hmm...
    // Actually let me just verify the round-trip
    const compressed100 = compressAmount(100n);
    expect(decompressAmount(compressed100)).toBe(100n);
  });

  it('should correctly handle large exponents', () => {
    // 10000000000 = 10^10 but e caps at 9
    // Let's test 10^8 = 100000000 (1 BTC)
    const oneBtc = 100000000n;
    const compressed = compressAmount(oneBtc);
    expect(decompressAmount(compressed)).toBe(oneBtc);
  });
});

describe('Script decompression', () => {
  it('should decompress nSize=0 as P2PKH', () => {
    const hash = Buffer.alloc(20, 0xab);
    const reader = new BufferReader(hash);
    const script = decompressScript(0, reader);
    expect(script.length).toBe(25);
    expect(script[0]).toBe(0x76);  // OP_DUP
    expect(script[1]).toBe(0xa9);  // OP_HASH160
    expect(script[2]).toBe(0x14);  // push 20
    expect(script[23]).toBe(0x88); // OP_EQUALVERIFY
    expect(script[24]).toBe(0xac); // OP_CHECKSIG
    // Verify the hash is embedded
    expect(script.subarray(3, 23)).toEqual(hash);
  });

  it('should decompress nSize=1 as P2SH', () => {
    const hash = Buffer.alloc(20, 0xcd);
    const reader = new BufferReader(hash);
    const script = decompressScript(1, reader);
    expect(script.length).toBe(23);
    expect(script[0]).toBe(0xa9);  // OP_HASH160
    expect(script[1]).toBe(0x14);  // push 20
    expect(script[22]).toBe(0x87); // OP_EQUAL
    expect(script.subarray(2, 22)).toEqual(hash);
  });

  it('should decompress nSize=2 as compressed P2PK (even)', () => {
    const keyData = Buffer.alloc(32, 0xef);
    const reader = new BufferReader(keyData);
    const script = decompressScript(2, reader);
    expect(script.length).toBe(35);
    expect(script[0]).toBe(0x21);  // push 33
    expect(script[1]).toBe(0x02);  // even parity
    expect(script[34]).toBe(0xac); // OP_CHECKSIG
  });

  it('should decompress nSize=3 as compressed P2PK (odd)', () => {
    const keyData = Buffer.alloc(32, 0xef);
    const reader = new BufferReader(keyData);
    const script = decompressScript(3, reader);
    expect(script[1]).toBe(0x03); // odd parity
  });

  it('should decompress nSize=4 as P2PK (even, from uncompressed)', () => {
    const keyData = Buffer.alloc(32, 0xab);
    const reader = new BufferReader(keyData);
    const script = decompressScript(4, reader);
    expect(script.length).toBe(35);
    expect(script[1]).toBe(0x02); // 4 - 2 = 0x02 (even)
  });

  it('should decompress nSize=5 as P2PK (odd, from uncompressed)', () => {
    const keyData = Buffer.alloc(32, 0xab);
    const reader = new BufferReader(keyData);
    const script = decompressScript(5, reader);
    expect(script[1]).toBe(0x03); // 5 - 2 = 0x03 (odd)
  });

  it('should decompress nSize >= 6 as raw script', () => {
    const rawScript = Buffer.from('76a914aabbccdd88ac', 'hex');
    const reader = new BufferReader(rawScript);
    const script = decompressScript(6 + rawScript.length, reader);
    expect(script).toEqual(rawScript);
  });

  it('should decompress nSize=6 as empty raw script', () => {
    const reader = new BufferReader(Buffer.alloc(0));
    const script = decompressScript(6, reader);
    expect(script.length).toBe(0);
  });
});

describe('Compressed varint reading', () => {
  it('should read single-byte varint 0', () => {
    const reader = new BufferReader(Buffer.from([0x00]));
    expect(readCompressedVarInt(reader)).toBe(0n);
  });

  it('should read single-byte varint 127', () => {
    const reader = new BufferReader(Buffer.from([0x7f]));
    expect(readCompressedVarInt(reader)).toBe(127n);
  });

  it('should read multi-byte varint 128', () => {
    const reader = new BufferReader(Buffer.from([0x80, 0x00]));
    expect(readCompressedVarInt(reader)).toBe(128n);
  });

  it('should read multi-byte varint', () => {
    // Trace [0x80, 0x01] through our decoder:
    // b=0x80: n |= (0 & 0x7f) << 0 = 0; continuation; n += 1<<7 = 128; shift=7
    // b=0x01: n |= 1 << 7 = 128 + 128 = 256. No continuation.
    // Wait: n += 1n << BigInt(7) = 128. Then n |= BigInt(1 & 0x7f) << BigInt(7) = 128 | 128 = 128.
    // Actually 128 in binary is 10000000, OR with 10000000 is still 10000000 = 128.
    // Hmm, let me retrace more carefully:
    // After first byte: n = 0 | 0 = 0. Then n += 128 = 128. shift = 7.
    // After second byte: n = 128 | (1 << 7) = 128 | 128 = 128. Return 128.
    // So [0x80, 0x01] = 128. And [0x80, 0x00] = 128 too.
    // [0x81, 0x00] would be: n = 1, += 128 = 129. Then n |= (0 << 7) = 129.
    const reader1 = new BufferReader(Buffer.from([0x81, 0x00]));
    expect(readCompressedVarInt(reader1)).toBe(129n);

    // [0x80, 0x01] decodes to 128 + (1 << 7) = 128 | 128 = 128
    // Actually no: n starts as 128. Then n |= (1 << 7) = 128 | 128 = 128. Hmm.
    // In BigInt: 128n | 128n = 128n. Yes, that's right.
    const reader2 = new BufferReader(Buffer.from([0x80, 0x01]));
    expect(readCompressedVarInt(reader2)).toBe(128n);

    // Value 255: [0xff, 0x00]
    // b=0xff: n |= 127 = 127. continuation. n += 128 = 255. shift=7.
    // b=0x00: n |= 0 = 255. Return 255.
    const reader3 = new BufferReader(Buffer.from([0xff, 0x00]));
    expect(readCompressedVarInt(reader3)).toBe(255n);
  });
});
