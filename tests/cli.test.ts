import { describe, it, expect, beforeAll } from 'vitest';
import { execSync } from 'child_process';
import { readFileSync, existsSync, rmSync } from 'fs';
import { join } from 'path';

const ROOT = join(import.meta.dirname, '..');

describe('CLI integration', () => {
  beforeAll(() => {
    // Clean out directory
    const outDir = join(ROOT, 'out');
    if (existsSync(outDir)) {
      rmSync(outDir, { recursive: true });
    }
  });

  it('should analyze a fixture and produce JSON output + file', () => {
    const result = execSync(
      `npx tsx src/cli.ts fixtures/transactions/tx_simple_test.json`,
      { cwd: ROOT, encoding: 'utf-8' }
    );

    const report = JSON.parse(result);
    expect(report.ok).toBe(true);
    expect(report.txid).toBeTruthy();
    expect(report.txid.length).toBe(64);

    // Check file was written
    const filePath = join(ROOT, 'out', `${report.txid}.json`);
    expect(existsSync(filePath)).toBe(true);

    const fileContent = JSON.parse(readFileSync(filePath, 'utf-8'));
    expect(fileContent.txid).toBe(report.txid);
  });

  it('should produce correct fields in the report', () => {
    const result = execSync(
      `npx tsx src/cli.ts fixtures/transactions/tx_simple_test.json`,
      { cwd: ROOT, encoding: 'utf-8' }
    );

    const report = JSON.parse(result);
    expect(report.ok).toBe(true);
    expect(report.network).toBe('mainnet');
    expect(report.segwit).toBe(false);
    expect(report.wtxid).toBeNull();
    expect(report.version).toBe(1);
    expect(typeof report.locktime).toBe('number');
    expect(typeof report.size_bytes).toBe('number');
    expect(typeof report.weight).toBe('number');
    expect(typeof report.vbytes).toBe('number');
    expect(typeof report.total_input_sats).toBe('number');
    expect(typeof report.total_output_sats).toBe('number');
    expect(typeof report.fee_sats).toBe('number');
    expect(typeof report.fee_rate_sat_vb).toBe('number');
    expect(typeof report.rbf_signaling).toBe('boolean');
    expect(report.segwit_savings).toBeNull();

    // Vin
    expect(report.vin.length).toBe(1);
    expect(report.vin[0].txid).toBeTruthy();
    expect(typeof report.vin[0].sequence).toBe('number');
    expect(typeof report.vin[0].script_sig_hex).toBe('string');
    expect(typeof report.vin[0].script_asm).toBe('string');
    expect(Array.isArray(report.vin[0].witness)).toBe(true);
    expect(report.vin[0].script_type).toBeTruthy();
    expect(report.vin[0].prevout.value_sats).toBe(42505594);
    expect(typeof report.vin[0].relative_timelock).toBe('object');

    // Vout
    expect(report.vout.length).toBe(2);
    expect(report.vout[0].n).toBe(0);
    expect(report.vout[1].n).toBe(1);
    expect(typeof report.vout[0].script_pubkey_hex).toBe('string');
    expect(typeof report.vout[0].script_asm).toBe('string');
    expect(report.vout[0].script_type).toBeTruthy();

    // Warnings
    expect(Array.isArray(report.warnings)).toBe(true);
  });

  it('should exit 1 on invalid fixture', () => {
    try {
      execSync(`npx tsx src/cli.ts /dev/null`, { cwd: ROOT, encoding: 'utf-8', stdio: 'pipe' });
      expect.unreachable('Should have thrown');
    } catch (e: any) {
      expect(e.status).toBe(1);
      const stderr = e.stderr || e.stdout;
      const errorReport = JSON.parse(stderr);
      expect(errorReport.ok).toBe(false);
      expect(errorReport.error.code).toBeTruthy();
      expect(errorReport.error.message).toBeTruthy();
    }
  });

  it('should exit 1 on non-existent fixture', () => {
    try {
      execSync(`npx tsx src/cli.ts nonexistent.json`, { cwd: ROOT, encoding: 'utf-8', stdio: 'pipe' });
      expect.unreachable('Should have thrown');
    } catch (e: any) {
      expect(e.status).toBe(1);
    }
  });
});
