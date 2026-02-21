import { describe, it, expect } from 'vitest';
import { parseTransaction } from '../src/tx-parser.js';

describe('BufferReader + Transaction Parser', () => {

  // A real legacy P2PKH transaction (simplified, from Bitcoin wiki)
  // tx: 0100000001813f79011acb80925dfe69b3def355fe914bd1d96a3f5f71bf8303c6a989c7d1000000006b483045022100ed81ff192e75a3fd2304004dcadb746fa5e24c5031ccfcf21320b0277457c98f02207a986d955c6e0cb35d446a89d3f56100f4d7f67801c31967743a9c8e10615bed01210349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278afeffffff02a135ef01000000001976a914bc3b654dca7e56b04dca18f2566cdaf02e8d9ada88ac99c39800000000001976a9141c4bc762dd5423e332166702cb75f40df79fea1288ac19430600
  const legacyP2PKH = '0100000001813f79011acb80925dfe69b3def355fe914bd1d96a3f5f71bf8303c6a989c7d1000000006b483045022100ed81ff192e75a3fd2304004dcadb746fa5e24c5031ccfcf21320b0277457c98f02207a986d955c6e0cb35d446a89d3f56100f4d7f67801c31967743a9c8e10615bed01210349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278afeffffff02a135ef01000000001976a914bc3b654dca7e56b04dca18f2566cdaf02e8d9ada88ac99c39800000000001976a9141c4bc762dd5423e332166702cb75f40df79fea1288ac19430600';

  // A real SegWit P2WPKH transaction
  // This is a simple 1-in, 2-out segwit tx
  const segwitP2WPKH = '02000000000101d6ade6e12b61950e787a9e3a82db43ec16075c3e0e5a7d1fc8cee54cf6a51f3c0100000000fdffffff0240420f00000000001600147c15c8185e79a4a25f08ed2e7b5b5084f96811fb8816360000000000160014d3cff1e30a1e90e80e3baab6a4e7b55a5cf30f0a0247304402207c6cd692f890a765f2023ad5a16d7f08a5bd49a5fc2e91e50a08a8299fa27f7f022030f41ea42cf4ee86c3d5adfe27e4cb8f1e2c8a95bca9a47e4b3b7c8c7c3a2e8f0121036f393ebc7cc0f9dd6eee17ef1e8f3e9f1a4b5e3ff64ad6e63febbaba6e97d37700000000';

  describe('Legacy transaction parsing', () => {
    it('should parse a legacy P2PKH transaction', () => {
      const tx = parseTransaction(legacyP2PKH);

      expect(tx.version).toBe(1);
      expect(tx.segwit).toBe(false);
      expect(tx.inputs.length).toBe(1);
      expect(tx.outputs.length).toBe(2);
      expect(tx.locktime).toBe(410393);

      // Check input
      const inp = tx.inputs[0];
      expect(inp.txid).toBe('d1c789a9c60383bf715f3f6ad9d14b91fe55f3deb369fe5d9280cb1a01793f81');
      expect(inp.vout).toBe(0);
      expect(inp.scriptSig.length).toBe(107);
      expect(inp.sequence).toBe(0xfffffffe);
      expect(inp.witness).toEqual([]);

      // Check outputs
      expect(Number(tx.outputs[0].value)).toBe(32454049); // ~0.324 BTC
      expect(Number(tx.outputs[1].value)).toBe(10011545);

      // Size checks for legacy
      expect(tx.totalBytes).toBe(tx.nonWitnessBytes);
      expect(tx.witnessBytes).toBe(0);
    });

    it('should reject a tx that is too short', () => {
      expect(() => parseTransaction('0100000000')).toThrow();
    });

    it('should reject empty hex', () => {
      expect(() => parseTransaction('')).toThrow();
    });
  });

  describe('SegWit transaction parsing', () => {
    it('should parse a SegWit P2WPKH transaction', () => {
      const tx = parseTransaction(segwitP2WPKH);

      expect(tx.version).toBe(2);
      expect(tx.segwit).toBe(true);
      expect(tx.inputs.length).toBe(1);
      expect(tx.outputs.length).toBe(2);

      // Witness should have 2 items (sig + pubkey) for P2WPKH
      expect(tx.inputs[0].witness.length).toBe(2);
      // Witness items should be Buffers
      expect(Buffer.isBuffer(tx.inputs[0].witness[0])).toBe(true);
      expect(Buffer.isBuffer(tx.inputs[0].witness[1])).toBe(true);

      // ScriptSig should be empty for native segwit
      expect(tx.inputs[0].scriptSig.length).toBe(0);

      // Segwit tx should have witnessBytes > 0
      expect(tx.witnessBytes).toBeGreaterThan(0);
      expect(tx.totalBytes).toBe(tx.nonWitnessBytes + tx.witnessBytes);
    });

    it('should parse output values correctly for segwit tx', () => {
      const tx = parseTransaction(segwitP2WPKH);

      // First output: 0x00420f00 = 1000000 sats = 0.01 BTC
      expect(Number(tx.outputs[0].value)).toBe(1000000);
    });
  });

  describe('Edge cases', () => {
    it('should handle a coinbase-like input (txid all zeros)', () => {
      // Craft a minimal coinbase-like tx: version(4) + 1 input with null txid + 1 output + locktime(4)
      // Version 1
      const version = '01000000';
      // 1 input
      const inputCount = '01';
      // txid: 32 zero bytes
      const txid = '0000000000000000000000000000000000000000000000000000000000000000';
      // vout: 0xFFFFFFFF
      const vout = 'ffffffff';
      // scriptSig: 4 bytes of arbitrary data
      const scriptSigLen = '04';
      const scriptSig = 'deadbeef';
      // sequence
      const sequence = 'ffffffff';
      // 1 output
      const outputCount = '01';
      // value: 50 BTC = 5000000000 sats
      const value = '00f2052a01000000';
      // scriptPubKey: OP_DUP OP_HASH160 push20 <hash> OP_EQUALVERIFY OP_CHECKSIG
      const scriptPubKeyLen = '19';
      const scriptPubKey = '76a91489abcdef0123456789abcdef0123456789abcdef88ac';
      // locktime
      const locktime = '00000000';

      const hex = version + inputCount + txid + vout + scriptSigLen + scriptSig +
        sequence + outputCount + value + scriptPubKeyLen + scriptPubKey + locktime;

      const tx = parseTransaction(hex);
      expect(tx.inputs[0].txid).toBe('0000000000000000000000000000000000000000000000000000000000000000');
      expect(tx.inputs[0].vout).toBe(0xffffffff);
      expect(Number(tx.outputs[0].value)).toBe(5000000000);
    });

    it('should correctly parse multiple inputs and outputs', () => {
      // Build a 2-in, 3-out legacy tx
      const version = '02000000';
      const inputCount = '02';
      // Input 1
      const txid1 = 'aa'.repeat(32);
      const vout1 = '00000000';
      const scriptSig1Len = '00';
      const seq1 = 'fdffffff'; // RBF signal
      // Input 2
      const txid2 = 'bb'.repeat(32);
      const vout2 = '01000000';
      const scriptSig2Len = '00';
      const seq2 = 'ffffffff';
      // 3 outputs
      const outputCount = '03';
      // Output 0: 10000 sats
      const val0 = '1027000000000000';
      const spk0Len = '00';
      // Output 1: 20000 sats
      const val1 = '204e000000000000';
      const spk1Len = '00';
      // Output 2: 5000 sats
      const val2 = '8813000000000000';
      const spk2Len = '00';
      const locktime = '40420f00'; // 1000000

      const hex = version + inputCount +
        txid1 + vout1 + scriptSig1Len + seq1 +
        txid2 + vout2 + scriptSig2Len + seq2 +
        outputCount +
        val0 + spk0Len +
        val1 + spk1Len +
        val2 + spk2Len +
        locktime;

      const tx = parseTransaction(hex);
      expect(tx.version).toBe(2);
      expect(tx.inputs.length).toBe(2);
      expect(tx.outputs.length).toBe(3);
      expect(tx.locktime).toBe(1000000);

      expect(tx.inputs[0].txid).toBe('aa'.repeat(32));
      expect(tx.inputs[1].txid).toBe('bb'.repeat(32));
      expect(tx.inputs[1].vout).toBe(1);

      expect(Number(tx.outputs[0].value)).toBe(10000);
      expect(Number(tx.outputs[1].value)).toBe(20000);
      expect(Number(tx.outputs[2].value)).toBe(5000);
    });
  });
});
