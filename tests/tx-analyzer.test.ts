import { describe, it, expect } from 'vitest';
import { parseTransaction } from '../src/tx-parser.js';
import { analyzeTransaction, type Prevout, type TxReport } from '../src/tx-analyzer.js';

// Helper to build a simple legacy tx for testing
function buildSimpleLegacyTx(): string {
  const version = '01000000';
  const inputCount = '01';
  const txid = 'aa'.repeat(32);
  const vout = '00000000';
  // scriptSig: P2PKH-style sig+pubkey
  const scriptSig = '48' + '30' + '44'.repeat(69) + '01' + '21' + 'cc'.repeat(33);
  const scriptSigLen = (scriptSig.length / 2).toString(16).padStart(2, '0');
  const sequence = 'fdffffff'; // 0xfffffffd -> RBF
  const outputCount = '02';
  // Output 0: 50000 sats to P2PKH
  const val0 = '50c3000000000000';
  const spk0 = '76a91489abcdef0123456789abcdef0123456789abcdef88ac';
  const spk0Len = (spk0.length / 2).toString(16).padStart(2, '0');
  // Output 1: 10000 sats to P2WPKH
  const val1 = '1027000000000000';
  const spk1 = '00141234567890abcdef1234567890abcdef12345678';
  const spk1Len = (spk1.length / 2).toString(16).padStart(2, '0');
  const locktime = '40420f00'; // 1000000

  return version + inputCount + txid + vout + scriptSigLen + scriptSig +
    sequence + outputCount + val0 + spk0Len + spk0 + val1 + spk1Len + spk1 + locktime;
}

describe('Transaction analyzer', () => {
  it('should produce a valid report for a simple legacy tx', () => {
    const hex = buildSimpleLegacyTx();
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [{
      txid: 'aa'.repeat(32),
      vout: 0,
      value_sats: 70000, // 50000 + 10000 + 10000 fee
      script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
    }];

    const report = analyzeTransaction(tx, prevouts, 'mainnet');
    expect(report.ok).toBe(true);

    const r = report as TxReport;
    expect(r.txid.length).toBe(64);
    expect(r.wtxid).toBeNull(); // legacy
    expect(r.version).toBe(1);
    expect(r.locktime).toBe(1000000);
    expect(r.segwit).toBe(false);
    expect(r.segwit_savings).toBeNull();

    // Fees
    expect(r.total_input_sats).toBe(70000);
    expect(r.total_output_sats).toBe(60000);
    expect(r.fee_sats).toBe(10000);
    expect(r.fee_rate_sat_vb).toBeGreaterThan(0);

    // RBF
    expect(r.rbf_signaling).toBe(true);

    // Locktime
    expect(r.locktime_type).toBe('block_height');
    expect(r.locktime_value).toBe(1000000);

    // Outputs
    expect(r.vout.length).toBe(2);
    expect(r.vout[0].n).toBe(0);
    expect(r.vout[0].script_type).toBe('p2pkh');
    expect(r.vout[0].address).toBeTruthy();
    expect(r.vout[1].n).toBe(1);
    expect(r.vout[1].script_type).toBe('p2wpkh');
    expect(r.vout[1].address).toBeTruthy();

    // Inputs
    expect(r.vin.length).toBe(1);
    expect(r.vin[0].script_type).toBe('p2pkh');
    expect(r.vin[0].address).toBeTruthy();
  });

  it('should detect HIGH_FEE warning', () => {
    const hex = buildSimpleLegacyTx();
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [{
      txid: 'aa'.repeat(32),
      vout: 0,
      value_sats: 2_000_000, // huge fee
      script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
    }];

    const report = analyzeTransaction(tx, prevouts, 'mainnet') as TxReport;
    expect(report.ok).toBe(true);
    expect(report.fee_sats).toBe(1_940_000);
    expect(report.warnings.some(w => w.code === 'HIGH_FEE')).toBe(true);
  });

  it('should detect DUST_OUTPUT warning', () => {
    // Build a tx with a dust output (< 546 sats)
    const version = '02000000';
    const inputCount = '01';
    const txid = 'aa'.repeat(32);
    const vout = '00000000';
    const scriptSigLen = '00';
    const sequence = 'ffffffff';
    const outputCount = '01';
    // 100 sats = dust
    const val = '6400000000000000';
    const spk = '76a91489abcdef0123456789abcdef0123456789abcdef88ac';
    const spkLen = (spk.length / 2).toString(16).padStart(2, '0');
    const locktime = '00000000';

    const hex = version + inputCount + txid + vout + scriptSigLen + sequence +
      outputCount + val + spkLen + spk + locktime;
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [{
      txid: 'aa'.repeat(32),
      vout: 0,
      value_sats: 1000,
      script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
    }];

    const report = analyzeTransaction(tx, prevouts, 'mainnet') as TxReport;
    expect(report.ok).toBe(true);
    expect(report.warnings.some(w => w.code === 'DUST_OUTPUT')).toBe(true);
  });

  it('should detect RBF_SIGNALING warning', () => {
    const hex = buildSimpleLegacyTx(); // has sequence 0xfffffffd
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [{
      txid: 'aa'.repeat(32),
      vout: 0,
      value_sats: 70000,
      script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
    }];

    const report = analyzeTransaction(tx, prevouts, 'mainnet') as TxReport;
    expect(report.rbf_signaling).toBe(true);
    expect(report.warnings.some(w => w.code === 'RBF_SIGNALING')).toBe(true);
  });

  it('should error on missing prevout', () => {
    const hex = buildSimpleLegacyTx();
    const tx = parseTransaction(hex);

    // Provide wrong prevout
    const prevouts: Prevout[] = [{
      txid: 'bb'.repeat(32), // wrong txid
      vout: 0,
      value_sats: 70000,
      script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
    }];

    const report = analyzeTransaction(tx, prevouts, 'mainnet');
    expect(report.ok).toBe(false);
    if (!report.ok) {
      expect(report.error.code).toBeTruthy();
      expect(report.error.message).toBeTruthy();
    }
  });

  it('should error on duplicate prevout', () => {
    const hex = buildSimpleLegacyTx();
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [
      {
        txid: 'aa'.repeat(32),
        vout: 0,
        value_sats: 70000,
        script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
      },
      {
        txid: 'aa'.repeat(32),
        vout: 0,
        value_sats: 70000,
        script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
      },
    ];

    const report = analyzeTransaction(tx, prevouts, 'mainnet');
    expect(report.ok).toBe(false);
  });

  it('should error on extra prevouts', () => {
    const hex = buildSimpleLegacyTx();
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [
      {
        txid: 'aa'.repeat(32),
        vout: 0,
        value_sats: 70000,
        script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
      },
      {
        txid: 'cc'.repeat(32),
        vout: 1,
        value_sats: 5000,
        script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
      },
    ];

    const report = analyzeTransaction(tx, prevouts, 'mainnet');
    expect(report.ok).toBe(false);
  });
});

describe('Locktime classification', () => {
  it('should classify locktime 0 as none', () => {
    const version = '01000000';
    const inputCount = '01';
    const txid = 'aa'.repeat(32);
    const vout = '00000000';
    const scriptSigLen = '00';
    const sequence = 'ffffffff';
    const outputCount = '01';
    const val = '1027000000000000';
    const spk = '76a91489abcdef0123456789abcdef0123456789abcdef88ac';
    const spkLen = (spk.length / 2).toString(16).padStart(2, '0');
    const locktime = '00000000'; // 0

    const hex = version + inputCount + txid + vout + scriptSigLen + sequence +
      outputCount + val + spkLen + spk + locktime;
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [{
      txid: 'aa'.repeat(32), vout: 0, value_sats: 20000,
      script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
    }];

    const report = analyzeTransaction(tx, prevouts, 'mainnet') as TxReport;
    expect(report.locktime_type).toBe('none');
  });

  it('should classify locktime < 500M as block_height', () => {
    const version = '01000000';
    const inputCount = '01';
    const txid = 'aa'.repeat(32);
    const vout = '00000000';
    const scriptSigLen = '00';
    const sequence = 'ffffffff';
    const outputCount = '01';
    const val = '1027000000000000';
    const spk = '76a91489abcdef0123456789abcdef0123456789abcdef88ac';
    const spkLen = (spk.length / 2).toString(16).padStart(2, '0');
    // locktime = 800000 = 0x000c3500
    const locktime = '00350c00';

    const hex = version + inputCount + txid + vout + scriptSigLen + sequence +
      outputCount + val + spkLen + spk + locktime;
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [{
      txid: 'aa'.repeat(32), vout: 0, value_sats: 20000,
      script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
    }];

    const report = analyzeTransaction(tx, prevouts, 'mainnet') as TxReport;
    expect(report.locktime_type).toBe('block_height');
    expect(report.locktime_value).toBe(800000);
  });

  it('should classify locktime >= 500M as unix_timestamp', () => {
    const version = '01000000';
    const inputCount = '01';
    const txid = 'aa'.repeat(32);
    const vout = '00000000';
    const scriptSigLen = '00';
    const sequence = 'ffffffff';
    const outputCount = '01';
    const val = '1027000000000000';
    const spk = '76a91489abcdef0123456789abcdef0123456789abcdef88ac';
    const spkLen = (spk.length / 2).toString(16).padStart(2, '0');
    // locktime = 1710000000 = 0x65E12F80
    const buf = Buffer.alloc(4);
    buf.writeUInt32LE(1710000000, 0);
    const locktime = buf.toString('hex');

    const hex = version + inputCount + txid + vout + scriptSigLen + sequence +
      outputCount + val + spkLen + spk + locktime;
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [{
      txid: 'aa'.repeat(32), vout: 0, value_sats: 20000,
      script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
    }];

    const report = analyzeTransaction(tx, prevouts, 'mainnet') as TxReport;
    expect(report.locktime_type).toBe('unix_timestamp');
    expect(report.locktime_value).toBe(1710000000);
  });
});

describe('Relative timelock (BIP68)', () => {
  function makeTxWithSequence(sequence: string, version: string = '02000000'): string {
    const inputCount = '01';
    const txid = 'aa'.repeat(32);
    const vout = '00000000';
    const scriptSigLen = '00';
    const outputCount = '01';
    const val = '1027000000000000';
    const spk = '76a91489abcdef0123456789abcdef0123456789abcdef88ac';
    const spkLen = (spk.length / 2).toString(16).padStart(2, '0');
    const locktime = '00000000';

    return version + inputCount + txid + vout + scriptSigLen + sequence +
      outputCount + val + spkLen + spk + locktime;
  }

  const defaultPrevouts: Prevout[] = [{
    txid: 'aa'.repeat(32), vout: 0, value_sats: 20000,
    script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
  }];

  it('should detect block-based relative timelock', () => {
    // sequence = 7 (0x00000007) -> blocks-based, value = 7
    const seq = Buffer.alloc(4);
    seq.writeUInt32LE(7, 0);
    const hex = makeTxWithSequence(seq.toString('hex'));
    const tx = parseTransaction(hex);
    const report = analyzeTransaction(tx, defaultPrevouts, 'mainnet') as TxReport;

    expect(report.vin[0].relative_timelock.enabled).toBe(true);
    expect(report.vin[0].relative_timelock.type).toBe('blocks');
    expect(report.vin[0].relative_timelock.value).toBe(7);
  });

  it('should detect time-based relative timelock', () => {
    // sequence = 0x00400001 -> time-based, value = 1 * 512 = 512 seconds
    const seq = Buffer.alloc(4);
    seq.writeUInt32LE(0x00400001, 0);
    const hex = makeTxWithSequence(seq.toString('hex'));
    const tx = parseTransaction(hex);
    const report = analyzeTransaction(tx, defaultPrevouts, 'mainnet') as TxReport;

    expect(report.vin[0].relative_timelock.enabled).toBe(true);
    expect(report.vin[0].relative_timelock.type).toBe('time');
    expect(report.vin[0].relative_timelock.value).toBe(512);
  });

  it('should disable relative timelock when bit 31 is set', () => {
    // sequence = 0x80000007 -> disabled
    const seq = Buffer.alloc(4);
    seq.writeUInt32LE(0x80000007, 0);
    const hex = makeTxWithSequence(seq.toString('hex'));
    const tx = parseTransaction(hex);
    const report = analyzeTransaction(tx, defaultPrevouts, 'mainnet') as TxReport;

    expect(report.vin[0].relative_timelock.enabled).toBe(false);
    expect(report.vin[0].relative_timelock.type).toBeUndefined();
    expect(report.vin[0].relative_timelock.value).toBeUndefined();
  });

  it('should disable relative timelock for version 1 tx', () => {
    const seq = Buffer.alloc(4);
    seq.writeUInt32LE(7, 0);
    const hex = makeTxWithSequence(seq.toString('hex'), '01000000');
    const tx = parseTransaction(hex);
    const report = analyzeTransaction(tx, defaultPrevouts, 'mainnet') as TxReport;

    expect(report.vin[0].relative_timelock.enabled).toBe(false);
  });
});

describe('OP_RETURN output fields', () => {
  it('should add OP_RETURN fields for an op_return output', () => {
    const version = '01000000';
    const inputCount = '01';
    const txid = 'aa'.repeat(32);
    const vout = '00000000';
    const scriptSigLen = '00';
    const sequence = 'ffffffff';
    const outputCount = '01';
    // 0 sats
    const val = '0000000000000000';
    // OP_RETURN OP_PUSHBYTES_8 "sob-2026"
    const spk = '6a08736f622d32303236';
    const spkLen = (spk.length / 2).toString(16).padStart(2, '0');
    const locktime = '00000000';

    const hex = version + inputCount + txid + vout + scriptSigLen + sequence +
      outputCount + val + spkLen + spk + locktime;
    const tx = parseTransaction(hex);

    const prevouts: Prevout[] = [{
      txid: 'aa'.repeat(32), vout: 0, value_sats: 1000,
      script_pubkey_hex: '76a91489abcdef0123456789abcdef0123456789abcdef88ac',
    }];

    const report = analyzeTransaction(tx, prevouts, 'mainnet') as TxReport;
    const opReturnOut = report.vout[0];

    expect(opReturnOut.script_type).toBe('op_return');
    expect(opReturnOut.address).toBeNull();
    expect(opReturnOut.op_return_data_hex).toBe('736f622d32303236');
    expect(opReturnOut.op_return_data_utf8).toBe('sob-2026');
    expect(opReturnOut.op_return_protocol).toBe('unknown');
  });
});
