import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execSync, spawn, type ChildProcess } from 'child_process';
import { join } from 'path';

const ROOT = join(import.meta.dirname, '..');
const PORT = 3999; // Use a different port to avoid conflicts

describe('Web server', () => {
  let server: ChildProcess;

  beforeAll(async () => {
    // Start the server
    server = spawn('npx', ['tsx', 'src/server.ts'], {
      cwd: ROOT,
      env: { ...process.env, PORT: String(PORT) },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    // Wait for server to print URL
    await new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('Server startup timeout')), 10000);
      server.stdout?.on('data', (data: Buffer) => {
        if (data.toString().includes('http://')) {
          clearTimeout(timeout);
          resolve();
        }
      });
      server.stderr?.on('data', (data: Buffer) => {
        // Don't reject on stderr - tsx may print warnings
      });
      server.on('error', (e) => { clearTimeout(timeout); reject(e); });
    });
  });

  afterAll(() => {
    if (server) {
      server.kill('SIGTERM');
    }
  });

  it('should respond to GET /api/health with 200 and ok:true', async () => {
    const resp = await fetch(`http://127.0.0.1:${PORT}/api/health`);
    expect(resp.status).toBe(200);
    const data = await resp.json();
    expect(data).toEqual({ ok: true });
  });

  it('should serve the frontend at /', async () => {
    const resp = await fetch(`http://127.0.0.1:${PORT}/`);
    expect(resp.status).toBe(200);
    const html = await resp.text();
    expect(html).toContain('Chain Lens');
    expect(html).toContain('Bitcoin Transaction Visualizer');
  });

  it('should analyze a transaction via POST /api/analyze', async () => {
    const fixture = {
      network: 'mainnet',
      raw_tx: '0100000001813f79011acb80925dfe69b3def355fe914bd1d96a3f5f71bf8303c6a989c7d1000000006b483045022100ed81ff192e75a3fd2304004dcadb746fa5e24c5031ccfcf21320b0277457c98f02207a986d955c6e0cb35d446a89d3f56100f4d7f67801c31967743a9c8e10615bed01210349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278afeffffff02a135ef01000000001976a914bc3b654dca7e56b04dca18f2566cdaf02e8d9ada88ac99c39800000000001976a9141c4bc762dd5423e332166702cb75f40df79fea1288ac19430600',
      prevouts: [{
        txid: 'd1c789a9c60383bf715f3f6ad9d14b91fe55f3deb369fe5d9280cb1a01793f81',
        vout: 0,
        value_sats: 42505594,
        script_pubkey_hex: '76a914a802fc56c704ce87c42d7c92eb75e7896bdc41ae88ac',
      }],
    };

    const resp = await fetch(`http://127.0.0.1:${PORT}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(fixture),
    });

    expect(resp.status).toBe(200);
    const report = await resp.json();
    expect(report.ok).toBe(true);
    expect(report.txid).toBeTruthy();
    expect(report.vin.length).toBe(1);
    expect(report.vout.length).toBe(2);
  });

  it('should return error for invalid input', async () => {
    const resp = await fetch(`http://127.0.0.1:${PORT}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });

    expect(resp.status).toBe(400);
    const data = await resp.json();
    expect(data.ok).toBe(false);
    expect(data.error.code).toBeTruthy();
    expect(data.error.message).toBeTruthy();
  });

  it('should return error for malformed raw_tx', async () => {
    const resp = await fetch(`http://127.0.0.1:${PORT}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        network: 'mainnet',
        raw_tx: 'deadbeef',
        prevouts: [],
      }),
    });

    expect(resp.status).toBe(400);
    const data = await resp.json();
    expect(data.ok).toBe(false);
  });
});
