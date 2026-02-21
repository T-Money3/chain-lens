import { describe, it, expect } from 'vitest';
import { parseTransaction } from '../src/tx-parser.js';
import { computeTxid, computeWtxid } from '../src/tx-id.js';
import { computeTxSize, computeSegwitSavings } from '../src/tx-weight.js';

describe('txid computation', () => {
  // Known legacy transaction: the pizza transaction is too large, use a known simple one.
  // tx e8a986aca9b33e37c8a8e0f40b836e22e3e5b5dc8bc1cbe45e3ca2bb21ac25ab
  // This is a real mainnet tx. We verify the txid against known value.
  const legacyHex = '0100000001813f79011acb80925dfe69b3def355fe914bd1d96a3f5f71bf8303c6a989c7d1000000006b483045022100ed81ff192e75a3fd2304004dcadb746fa5e24c5031ccfcf21320b0277457c98f02207a986d955c6e0cb35d446a89d3f56100f4d7f67801c31967743a9c8e10615bed01210349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278afeffffff02a135ef01000000001976a914bc3b654dca7e56b04dca18f2566cdaf02e8d9ada88ac99c39800000000001976a9141c4bc762dd5423e332166702cb75f40df79fea1288ac19430600';

  it('should compute correct txid for a legacy transaction', () => {
    const tx = parseTransaction(legacyHex);
    const txid = computeTxid(tx);
    // Known txid for this transaction (verified independently)
    expect(txid).toBe('452c629d67e41baec3ac6f04fe744b4b9617f8f859c63b3002f8684e7a4fee03');
    expect(txid.length).toBe(64);
  });

  it('should return null wtxid for legacy transactions', () => {
    const tx = parseTransaction(legacyHex);
    const wtxid = computeWtxid(tx);
    expect(wtxid).toBeNull();
  });

  // Known segwit transaction
  const segwitHex = '02000000000101d6ade6e12b61950e787a9e3a82db43ec16075c3e0e5a7d1fc8cee54cf6a51f3c0100000000fdffffff0240420f00000000001600147c15c8185e79a4a25f08ed2e7b5b5084f96811fb8816360000000000160014d3cff1e30a1e90e80e3baab6a4e7b55a5cf30f0a0247304402207c6cd692f890a765f2023ad5a16d7f08a5bd49a5fc2e91e50a08a8299fa27f7f022030f41ea42cf4ee86c3d5adfe27e4cb8f1e2c8a95bca9a47e4b3b7c8c7c3a2e8f0121036f393ebc7cc0f9dd6eee17ef1e8f3e9f1a4b5e3ff64ad6e63febbaba6e97d37700000000';

  it('should compute txid for a segwit transaction', () => {
    const tx = parseTransaction(segwitHex);
    const txid = computeTxid(tx);
    expect(txid.length).toBe(64);
    // txid should not include witness data
    expect(typeof txid).toBe('string');
  });

  it('should compute non-null wtxid for a segwit transaction', () => {
    const tx = parseTransaction(segwitHex);
    const wtxid = computeWtxid(tx);
    expect(wtxid).not.toBeNull();
    expect(wtxid!.length).toBe(64);
    // wtxid should differ from txid for segwit
    const txid = computeTxid(tx);
    expect(wtxid).not.toBe(txid);
  });
});

describe('weight/size computation', () => {
  const legacyHex = '0100000001813f79011acb80925dfe69b3def355fe914bd1d96a3f5f71bf8303c6a989c7d1000000006b483045022100ed81ff192e75a3fd2304004dcadb746fa5e24c5031ccfcf21320b0277457c98f02207a986d955c6e0cb35d446a89d3f56100f4d7f67801c31967743a9c8e10615bed01210349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278afeffffff02a135ef01000000001976a914bc3b654dca7e56b04dca18f2566cdaf02e8d9ada88ac99c39800000000001976a9141c4bc762dd5423e332166702cb75f40df79fea1288ac19430600';

  const segwitHex = '02000000000101d6ade6e12b61950e787a9e3a82db43ec16075c3e0e5a7d1fc8cee54cf6a51f3c0100000000fdffffff0240420f00000000001600147c15c8185e79a4a25f08ed2e7b5b5084f96811fb8816360000000000160014d3cff1e30a1e90e80e3baab6a4e7b55a5cf30f0a0247304402207c6cd692f890a765f2023ad5a16d7f08a5bd49a5fc2e91e50a08a8299fa27f7f022030f41ea42cf4ee86c3d5adfe27e4cb8f1e2c8a95bca9a47e4b3b7c8c7c3a2e8f0121036f393ebc7cc0f9dd6eee17ef1e8f3e9f1a4b5e3ff64ad6e63febbaba6e97d37700000000';

  it('should compute correct size for a legacy transaction', () => {
    const tx = parseTransaction(legacyHex);
    const size = computeTxSize(tx);

    // Legacy tx: size_bytes = hex.length / 2
    expect(size.sizeBytes).toBe(legacyHex.length / 2);
    // For legacy: weight = size * 4
    expect(size.weight).toBe(size.sizeBytes * 4);
    // vbytes = ceil(weight/4) = sizeBytes for legacy
    expect(size.vbytes).toBe(size.sizeBytes);
    // No witness data
    expect(size.witnessBytes).toBe(0);
    expect(size.nonWitnessBytes).toBe(size.sizeBytes);
  });

  it('should compute correct size for a segwit transaction', () => {
    const tx = parseTransaction(segwitHex);
    const size = computeTxSize(tx);

    // Full size = hex.length / 2
    expect(size.sizeBytes).toBe(segwitHex.length / 2);
    // Witness bytes should be > 0
    expect(size.witnessBytes).toBeGreaterThan(0);
    // nonWitness + witness = total
    expect(size.nonWitnessBytes + size.witnessBytes).toBe(size.sizeBytes);
    // Weight should be less than sizeBytes * 4 (discount)
    expect(size.weight).toBeLessThan(size.sizeBytes * 4);
    // vbytes should be less than sizeBytes
    expect(size.vbytes).toBeLessThanOrEqual(size.sizeBytes);
    expect(size.vbytes).toBeGreaterThan(0);
  });

  it('should compute segwit savings for segwit tx', () => {
    const tx = parseTransaction(segwitHex);
    const savings = computeSegwitSavings(tx);

    expect(savings).not.toBeNull();
    expect(savings!.savings_pct).toBeGreaterThan(0);
    expect(savings!.savings_pct).toBeLessThan(100);
    expect(savings!.weight_actual).toBeLessThan(savings!.weight_if_legacy);
    expect(savings!.total_bytes).toBe(savings!.witness_bytes + savings!.non_witness_bytes);
  });

  it('should return null segwit savings for legacy tx', () => {
    const tx = parseTransaction(legacyHex);
    const savings = computeSegwitSavings(tx);
    expect(savings).toBeNull();
  });
});
