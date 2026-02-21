#!/usr/bin/env node
/**
 * Web server for Chain Lens transaction visualizer.
 */
import express from 'express';
import multer from 'multer';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { parseTransaction } from './tx-parser.js';
import { analyzeTransaction, type Prevout } from './tx-analyzer.js';
import { analyzeBlock } from './block-parser.js';
import { writeFileSync, mkdirSync, rmSync } from 'fs';
import { tmpdir } from 'os';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PORT = parseInt(process.env.PORT || '3000', 10);

const app = express();
app.use(express.json({ limit: '50mb' }));

const upload = multer({ dest: join(tmpdir(), 'chain-lens-uploads') });

// Health endpoint
app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

// Analyze a transaction from fixture JSON
app.post('/api/analyze', (req, res) => {
  try {
    const { network, raw_tx, prevouts } = req.body;

    if (!raw_tx || !prevouts || !network) {
      res.status(400).json({
        ok: false,
        error: { code: 'INVALID_INPUT', message: 'Missing network, raw_tx, or prevouts' },
      });
      return;
    }

    const tx = parseTransaction(raw_tx);
    const report = analyzeTransaction(tx, prevouts, network);
    res.json(report);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    res.status(400).json({
      ok: false,
      error: { code: 'INVALID_TX', message: msg },
    });
  }
});

// Analyze block files
app.post('/api/analyze-block', upload.fields([
  { name: 'blk', maxCount: 1 },
  { name: 'rev', maxCount: 1 },
  { name: 'xor', maxCount: 1 },
]), (req, res) => {
  try {
    const files = req.files as Record<string, Express.Multer.File[]>;
    if (!files.blk?.[0] || !files.rev?.[0] || !files.xor?.[0]) {
      res.status(400).json({
        ok: false,
        error: { code: 'INVALID_INPUT', message: 'Missing blk, rev, or xor file' },
      });
      return;
    }

    const results = analyzeBlock(
      files.blk[0].path,
      files.rev[0].path,
      files.xor[0].path,
    );

    res.json({ ok: true, blocks: results });
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    res.status(400).json({
      ok: false,
      error: { code: 'BLOCK_PARSE_ERROR', message: msg },
    });
  }
});

// Serve static frontend
app.get('/', (_req, res) => {
  res.send(getIndexHtml());
});

const server = app.listen(PORT, '127.0.0.1', () => {
  console.log(`http://127.0.0.1:${PORT}`);
});

process.on('SIGTERM', () => server.close());
process.on('SIGINT', () => server.close());

function getIndexHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Chain Lens - Bitcoin Transaction Visualizer</title>
<style>
:root {
  --bg: #0f1419;
  --surface: #1a2332;
  --surface2: #243044;
  --border: #2d3f56;
  --text: #e1e8f0;
  --text2: #8899aa;
  --accent: #f7931a;
  --accent2: #4ecdc4;
  --green: #2ecc71;
  --red: #e74c3c;
  --blue: #3498db;
  --purple: #9b59b6;
  --yellow: #f39c12;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: 'SF Mono', 'Menlo', monospace; background: var(--bg); color: var(--text); min-height: 100vh; }
.container { max-width: 1200px; margin: 0 auto; padding: 20px; }
header { text-align: center; padding: 30px 0; border-bottom: 2px solid var(--accent); margin-bottom: 30px; }
header h1 { font-size: 2em; color: var(--accent); }
header p { color: var(--text2); margin-top: 8px; }

.tabs { display: flex; gap: 10px; margin-bottom: 20px; }
.tab { padding: 10px 20px; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; cursor: pointer; color: var(--text2); font-size: 14px; font-family: inherit; }
.tab.active { background: var(--accent); color: #000; border-color: var(--accent); }

.input-section { background: var(--surface); border-radius: 12px; padding: 20px; margin-bottom: 20px; border: 1px solid var(--border); }
.input-section h3 { color: var(--accent); margin-bottom: 12px; }
textarea { width: 100%; min-height: 120px; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; color: var(--text); padding: 12px; font-family: inherit; font-size: 13px; resize: vertical; }
textarea:focus { outline: none; border-color: var(--accent); }
button.analyze { background: var(--accent); color: #000; border: none; padding: 12px 30px; border-radius: 8px; font-weight: bold; cursor: pointer; font-size: 14px; font-family: inherit; margin-top: 10px; }
button.analyze:hover { opacity: 0.9; }
button.analyze:disabled { opacity: 0.5; cursor: not-allowed; }

.error { background: rgba(231,76,60,0.15); border: 1px solid var(--red); border-radius: 8px; padding: 15px; margin: 15px 0; color: var(--red); }

.report { animation: fadeIn 0.3s ease; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }

.summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }
.stat { background: var(--surface); border-radius: 10px; padding: 16px; border: 1px solid var(--border); }
.stat .label { font-size: 11px; color: var(--text2); text-transform: uppercase; letter-spacing: 1px; }
.stat .value { font-size: 20px; margin-top: 4px; color: var(--text); word-break: break-all; }
.stat .value.green { color: var(--green); }
.stat .value.accent { color: var(--accent); }
.stat .value.red { color: var(--red); }

.txid-display { background: var(--surface); border-radius: 10px; padding: 16px; margin-bottom: 20px; border: 1px solid var(--border); word-break: break-all; }
.txid-display .label { font-size: 11px; color: var(--text2); text-transform: uppercase; letter-spacing: 1px; }
.txid-display .hash { font-size: 14px; color: var(--accent); margin-top: 4px; }

.flow-diagram { background: var(--surface); border-radius: 12px; padding: 20px; margin-bottom: 20px; border: 1px solid var(--border); }
.flow-diagram h3 { color: var(--accent2); margin-bottom: 15px; }
.flow-container { display: flex; align-items: flex-start; gap: 20px; }
.flow-side { flex: 1; }
.flow-arrow { display: flex; align-items: center; justify-content: center; font-size: 30px; color: var(--accent); min-width: 60px; padding-top: 20px; }
.flow-item { background: var(--surface2); border-radius: 8px; padding: 12px; margin-bottom: 8px; border-left: 3px solid var(--accent); }
.flow-item.output { border-left-color: var(--green); }
.flow-item.fee { border-left-color: var(--red); background: rgba(231,76,60,0.1); }
.flow-item .fi-label { font-size: 11px; color: var(--text2); }
.flow-item .fi-value { font-size: 16px; margin-top: 2px; }
.flow-item .fi-type { display: inline-block; font-size: 10px; padding: 2px 6px; border-radius: 4px; background: var(--surface); color: var(--accent2); margin-top: 4px; }
.flow-item .fi-addr { font-size: 11px; color: var(--text2); margin-top: 2px; word-break: break-all; }

.warnings-section { margin-bottom: 20px; }
.warning-badge { display: inline-block; padding: 6px 12px; border-radius: 6px; font-size: 12px; margin: 4px; font-weight: bold; }
.warning-badge.HIGH_FEE { background: rgba(231,76,60,0.2); color: var(--red); }
.warning-badge.DUST_OUTPUT { background: rgba(243,156,18,0.2); color: var(--yellow); }
.warning-badge.RBF_SIGNALING { background: rgba(52,152,219,0.2); color: var(--blue); }
.warning-badge.UNKNOWN_OUTPUT_SCRIPT { background: rgba(155,89,182,0.2); color: var(--purple); }

.section { background: var(--surface); border-radius: 12px; padding: 20px; margin-bottom: 20px; border: 1px solid var(--border); }
.section h3 { color: var(--accent2); margin-bottom: 12px; cursor: pointer; }
.section h3:hover { text-decoration: underline; }

.savings-bar { display: flex; height: 30px; border-radius: 6px; overflow: hidden; margin-top: 10px; }
.savings-bar .actual { background: var(--green); display: flex; align-items: center; justify-content: center; font-size: 11px; color: #000; font-weight: bold; }
.savings-bar .saved { background: var(--surface2); display: flex; align-items: center; justify-content: center; font-size: 11px; color: var(--text2); }

table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-size: 11px; color: var(--text2); padding: 8px; border-bottom: 1px solid var(--border); text-transform: uppercase; }
td { padding: 8px; border-bottom: 1px solid var(--border); font-size: 13px; vertical-align: top; }

.tech-toggle { font-size: 12px; color: var(--blue); cursor: pointer; margin-top: 8px; display: inline-block; }
.tech-details { display: none; background: var(--bg); border-radius: 6px; padding: 10px; margin-top: 8px; font-size: 12px; word-break: break-all; }
.tech-details.visible { display: block; }

.tooltip { position: relative; display: inline-block; border-bottom: 1px dotted var(--text2); cursor: help; }
.tooltip .tip-text { visibility: hidden; background: var(--surface2); color: var(--text); text-align: left; border-radius: 6px; padding: 8px 12px; position: absolute; z-index: 10; bottom: 125%; left: 50%; transform: translateX(-50%); width: 250px; font-size: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.5); border: 1px solid var(--border); }
.tooltip:hover .tip-text { visibility: visible; }

.block-section { margin-bottom: 20px; }
.block-section h3 { color: var(--accent); }
.block-tx-list { max-height: 600px; overflow-y: auto; }
.block-tx-item { background: var(--surface2); border-radius: 8px; padding: 12px; margin-bottom: 8px; cursor: pointer; }
.block-tx-item:hover { border-left: 3px solid var(--accent); }

.file-upload { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
.file-upload label { flex: 1; min-width: 200px; }
.file-upload label span { display: block; font-size: 12px; color: var(--text2); margin-bottom: 4px; }
.file-upload input[type=file] { width: 100%; background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 8px; color: var(--text); font-family: inherit; }

.loading { text-align: center; padding: 40px; color: var(--text2); }
.spinner { display: inline-block; width: 30px; height: 30px; border: 3px solid var(--border); border-top: 3px solid var(--accent); border-radius: 50%; animation: spin 1s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Chain Lens</h1>
    <p>Bitcoin Transaction Visualizer &mdash; Understand any transaction in plain English</p>
  </header>

  <div class="tabs">
    <button class="tab active" onclick="switchTab('tx')">Transaction</button>
    <button class="tab" onclick="switchTab('block')">Block</button>
  </div>

  <div id="tx-tab">
    <div class="input-section">
      <h3>Analyze a Transaction</h3>
      <p style="color:var(--text2);font-size:13px;margin-bottom:10px;">Paste a fixture JSON (with network, raw_tx, and prevouts) below:</p>
      <textarea id="fixture-input" placeholder='{"network":"mainnet","raw_tx":"0200000001...","prevouts":[...]}'></textarea>
      <br>
      <button class="analyze" onclick="analyzeTx()" id="analyze-btn">Analyze Transaction</button>
    </div>
  </div>

  <div id="block-tab" style="display:none">
    <div class="input-section">
      <h3>Analyze a Block</h3>
      <p style="color:var(--text2);font-size:13px;margin-bottom:10px;">Upload Bitcoin Core data files:</p>
      <div class="file-upload">
        <label><span>Block data (blk*.dat)</span><input type="file" id="blk-file"></label>
        <label><span>Undo data (rev*.dat)</span><input type="file" id="rev-file"></label>
        <label><span>XOR key (xor.dat)</span><input type="file" id="xor-file"></label>
      </div>
      <button class="analyze" onclick="analyzeBlockFiles()" id="analyze-block-btn">Analyze Block</button>
    </div>
  </div>

  <div id="loading" style="display:none" class="loading"><div class="spinner"></div><p style="margin-top:10px">Analyzing...</p></div>
  <div id="error-box"></div>
  <div id="report-container"></div>
</div>

<script>
function switchTab(tab) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('tx-tab').style.display = tab === 'tx' ? '' : 'none';
  document.getElementById('block-tab').style.display = tab === 'block' ? '' : 'none';
  document.querySelector('.tab:nth-child(' + (tab === 'tx' ? '1' : '2') + ')').classList.add('active');
  document.getElementById('report-container').innerHTML = '';
  document.getElementById('error-box').innerHTML = '';
}

function formatSats(sats) {
  const btc = (sats / 1e8).toFixed(8);
  return sats.toLocaleString() + ' sats (' + btc + ' BTC)';
}

function shortAddr(addr) {
  if (!addr) return 'Unknown';
  if (addr.length <= 16) return addr;
  return addr.slice(0, 10) + '...' + addr.slice(-6);
}

function typeLabel(t) {
  const labels = {
    p2pkh: 'P2PKH (Legacy)', p2sh: 'P2SH', p2wpkh: 'P2WPKH (SegWit)',
    p2wsh: 'P2WSH', p2tr: 'P2TR (Taproot)', 'p2tr_keypath': 'P2TR Key Path',
    'p2tr_scriptpath': 'P2TR Script Path', 'p2sh-p2wpkh': 'P2SH-P2WPKH (Nested SegWit)',
    'p2sh-p2wsh': 'P2SH-P2WSH', op_return: 'OP_RETURN', unknown: 'Unknown'
  };
  return labels[t] || t;
}

function warningDesc(code) {
  const d = {
    HIGH_FEE: 'This transaction pays an unusually high fee',
    DUST_OUTPUT: 'Contains a "dust" output (too small to spend economically)',
    RBF_SIGNALING: 'This transaction can be replaced before confirmation (Replace-By-Fee)',
    UNKNOWN_OUTPUT_SCRIPT: 'Contains an output with an unrecognized script type'
  };
  return d[code] || code;
}

async function analyzeTx() {
  const input = document.getElementById('fixture-input').value.trim();
  if (!input) return;
  document.getElementById('error-box').innerHTML = '';
  document.getElementById('report-container').innerHTML = '';
  document.getElementById('loading').style.display = '';
  try {
    const fixture = JSON.parse(input);
    const resp = await fetch('/api/analyze', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(fixture)
    });
    const report = await resp.json();
    document.getElementById('loading').style.display = 'none';
    if (report.ok) renderReport(report);
    else showError(report.error.message);
  } catch(e) { document.getElementById('loading').style.display = 'none'; showError(e.message); }
}

async function analyzeBlockFiles() {
  const blk = document.getElementById('blk-file').files[0];
  const rev = document.getElementById('rev-file').files[0];
  const xor = document.getElementById('xor-file').files[0];
  if (!blk || !rev || !xor) { showError('Please select all three files'); return; }
  document.getElementById('error-box').innerHTML = '';
  document.getElementById('report-container').innerHTML = '';
  document.getElementById('loading').style.display = '';
  try {
    const form = new FormData();
    form.append('blk', blk);
    form.append('rev', rev);
    form.append('xor', xor);
    const resp = await fetch('/api/analyze-block', { method: 'POST', body: form });
    const data = await resp.json();
    document.getElementById('loading').style.display = 'none';
    if (data.ok && data.blocks) renderBlockResults(data.blocks);
    else showError(data.error?.message || 'Unknown error');
  } catch(e) { document.getElementById('loading').style.display = 'none'; showError(e.message); }
}

function showError(msg) {
  document.getElementById('error-box').innerHTML = '<div class="error"><strong>Error:</strong> ' + escHtml(msg) + '</div>';
}

function escHtml(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }

function renderReport(r) {
  const c = document.getElementById('report-container');
  let html = '<div class="report">';

  // Story section
  html += '<div class="section"><h3>What happened?</h3>';
  html += '<p style="color:var(--text);line-height:1.6">';
  html += 'This transaction moved <strong style="color:var(--accent)">' + formatSats(r.total_output_sats) + '</strong> ';
  html += 'by spending <strong>' + r.vin.length + ' input' + (r.vin.length > 1 ? 's' : '') + '</strong> ';
  html += 'and creating <strong>' + r.vout.length + ' output' + (r.vout.length > 1 ? 's' : '') + '</strong>. ';
  html += 'A fee of <strong style="color:var(--red)">' + formatSats(r.fee_sats) + '</strong> ';
  html += '(' + r.fee_rate_sat_vb + ' sat/vB) was paid to miners.';
  if (r.segwit) html += ' This is a <span class="tooltip">SegWit<span class="tip-text">Segregated Witness separates signature data from the transaction, reducing its effective size and cost.</span></span> transaction.';
  else html += ' This is a <span class="tooltip">legacy<span class="tip-text">A pre-SegWit transaction format where all data counts equally toward the size limit.</span></span> transaction.';
  html += '</p></div>';

  // Transaction ID
  html += '<div class="txid-display"><div class="label">Transaction ID (txid)</div><div class="hash">' + r.txid + '</div>';
  if (r.wtxid) html += '<div class="label" style="margin-top:8px">Witness Transaction ID (wtxid)</div><div class="hash" style="color:var(--accent2)">' + r.wtxid + '</div>';
  html += '</div>';

  // Key stats
  html += '<div class="summary">';
  html += stat('Fee', formatSats(r.fee_sats), 'red');
  html += stat('Fee Rate', r.fee_rate_sat_vb + ' sat/vB', 'accent');
  html += stat('Size', r.size_bytes + ' bytes', '');
  html += stat('Weight', r.weight + ' WU', '');
  html += stat('Virtual Size', r.vbytes + ' vB', '');
  html += stat('Version', r.version, '');
  html += '</div>';

  // Warnings
  if (r.warnings.length > 0) {
    html += '<div class="warnings-section"><h3 style="color:var(--yellow);margin-bottom:8px">Warnings</h3>';
    r.warnings.forEach(w => {
      html += '<span class="warning-badge ' + w.code + '" title="' + warningDesc(w.code) + '">' + w.code + '</span>';
    });
    html += '</div>';
  }

  // Value flow diagram
  html += '<div class="flow-diagram"><h3>Value Flow</h3>';
  html += '<div class="flow-container">';
  html += '<div class="flow-side">';
  html += '<div style="font-size:12px;color:var(--text2);margin-bottom:8px;text-transform:uppercase">Inputs (what was spent)</div>';
  r.vin.forEach((inp, i) => {
    html += '<div class="flow-item">';
    html += '<div class="fi-label">Input #' + i + '</div>';
    html += '<div class="fi-value" style="color:var(--accent)">' + formatSats(inp.prevout.value_sats) + '</div>';
    html += '<span class="fi-type">' + typeLabel(inp.script_type) + '</span>';
    if (inp.address) html += '<div class="fi-addr">' + shortAddr(inp.address) + '</div>';
    html += '</div>';
  });
  html += '</div>';
  html += '<div class="flow-arrow">&rarr;</div>';
  html += '<div class="flow-side">';
  html += '<div style="font-size:12px;color:var(--text2);margin-bottom:8px;text-transform:uppercase">Outputs (who receives)</div>';
  r.vout.forEach(out => {
    html += '<div class="flow-item output">';
    html += '<div class="fi-label">Output #' + out.n + '</div>';
    html += '<div class="fi-value" style="color:var(--green)">' + formatSats(out.value_sats) + '</div>';
    html += '<span class="fi-type">' + typeLabel(out.script_type) + '</span>';
    if (out.address) html += '<div class="fi-addr">' + shortAddr(out.address) + '</div>';
    if (out.script_type === 'op_return' && out.op_return_data_utf8) html += '<div style="font-size:12px;color:var(--purple);margin-top:4px">Data: ' + escHtml(out.op_return_data_utf8) + '</div>';
    html += '</div>';
  });
  // Fee "slice"
  html += '<div class="flow-item fee">';
  html += '<div class="fi-label">Miner Fee</div>';
  html += '<div class="fi-value" style="color:var(--red)">' + formatSats(r.fee_sats) + '</div>';
  html += '<div style="font-size:11px;color:var(--text2)">The difference between inputs and outputs goes to the miner</div>';
  html += '</div>';
  html += '</div></div></div>';

  // Timelock section
  html += '<div class="section"><h3>Timelocks & RBF</h3>';
  html += '<table><tr><th>Field</th><th>Value</th><th>Meaning</th></tr>';
  html += '<tr><td>Locktime</td><td>' + r.locktime_value + '</td><td>' +
    (r.locktime_type === 'none' ? 'No lock — can be mined immediately' :
     r.locktime_type === 'block_height' ? 'Cannot be mined before block #' + r.locktime_value :
     'Cannot be mined before Unix time ' + new Date(r.locktime_value * 1000).toISOString()) + '</td></tr>';
  html += '<tr><td><span class="tooltip">RBF<span class="tip-text">Replace-By-Fee allows the sender to replace this transaction with one paying a higher fee before it confirms. Signaled when any input has sequence &lt; 0xFFFFFFFE.</span></span></td><td>' +
    (r.rbf_signaling ? '<span style="color:var(--yellow)">Yes</span>' : 'No') + '</td><td>' +
    (r.rbf_signaling ? 'This tx can be replaced before confirmation' : 'Not replaceable') + '</td></tr>';
  r.vin.forEach((inp, i) => {
    const rt = inp.relative_timelock;
    html += '<tr><td>Input #' + i + ' relative lock</td><td>';
    if (rt.enabled) {
      html += rt.type === 'blocks' ? rt.value + ' blocks' : (rt.value / 512).toFixed(0) + ' intervals (' + rt.value + 's)';
    } else { html += 'Disabled'; }
    html += '</td><td>';
    if (rt.enabled) {
      html += rt.type === 'blocks' ? 'Must wait ' + rt.value + ' blocks after the spent output was confirmed' :
        'Must wait ' + rt.value + ' seconds after the spent output was confirmed';
    } else { html += 'No relative time constraint'; }
    html += '</td></tr>';
  });
  html += '</table></div>';

  // SegWit savings
  if (r.segwit_savings) {
    const s = r.segwit_savings;
    html += '<div class="section"><h3>SegWit Discount</h3>';
    html += '<p style="color:var(--text2);font-size:13px;margin-bottom:10px">SegWit separates witness data (signatures) from the rest, giving it a 75% weight discount.</p>';
    html += '<div class="summary">';
    html += stat('Non-witness', s.non_witness_bytes + ' bytes', '');
    html += stat('Witness', s.witness_bytes + ' bytes', '');
    html += stat('Actual Weight', s.weight_actual + ' WU', 'green');
    html += stat('Legacy Weight', s.weight_if_legacy + ' WU', 'red');
    html += stat('Savings', s.savings_pct + '%', 'green');
    html += '</div>';
    const actualPct = (s.weight_actual / s.weight_if_legacy * 100).toFixed(1);
    const savedPct = (100 - parseFloat(actualPct)).toFixed(1);
    html += '<div style="margin-top:10px">';
    html += '<div style="font-size:12px;color:var(--text2);margin-bottom:4px">Weight comparison: actual vs. if-legacy</div>';
    html += '<div class="savings-bar">';
    html += '<div class="actual" style="width:' + actualPct + '%">Actual: ' + s.weight_actual + '</div>';
    html += '<div class="saved" style="width:' + savedPct + '%">Saved: ' + (s.weight_if_legacy - s.weight_actual) + '</div>';
    html += '</div></div></div>';
  }

  // Technical details
  html += '<div class="section"><h3 onclick="toggleTech()">Show Technical Details</h3>';
  html += '<div id="tech-section" class="tech-details">';
  html += '<h4 style="color:var(--accent);margin-bottom:8px">Inputs</h4>';
  r.vin.forEach((inp, i) => {
    html += '<div style="margin-bottom:12px;padding:8px;background:var(--surface2);border-radius:6px">';
    html += '<div><strong>Input #' + i + '</strong></div>';
    html += '<div>Prev txid: ' + inp.txid + ':' + inp.vout + '</div>';
    html += '<div>Sequence: 0x' + inp.sequence.toString(16).padStart(8, '0') + ' (' + inp.sequence + ')</div>';
    html += '<div>ScriptSig: ' + (inp.script_sig_hex || '(empty)') + '</div>';
    html += '<div>ASM: ' + escHtml(inp.script_asm || '(empty)') + '</div>';
    if (inp.witness.length > 0) {
      html += '<div>Witness: [' + inp.witness.map(w => '"' + w + '"').join(', ') + ']</div>';
    }
    if (inp.witness_script_asm) {
      html += '<div>Witness Script ASM: ' + escHtml(inp.witness_script_asm) + '</div>';
    }
    html += '</div>';
  });
  html += '<h4 style="color:var(--green);margin:12px 0 8px">Outputs</h4>';
  r.vout.forEach(out => {
    html += '<div style="margin-bottom:12px;padding:8px;background:var(--surface2);border-radius:6px">';
    html += '<div><strong>Output #' + out.n + '</strong> — ' + formatSats(out.value_sats) + '</div>';
    html += '<div>ScriptPubKey: ' + out.script_pubkey_hex + '</div>';
    html += '<div>ASM: ' + escHtml(out.script_asm) + '</div>';
    html += '<div>Type: ' + typeLabel(out.script_type) + '</div>';
    if (out.address) html += '<div>Address: ' + out.address + '</div>';
    if (out.op_return_data_hex !== undefined) {
      html += '<div>OP_RETURN data (hex): ' + out.op_return_data_hex + '</div>';
      if (out.op_return_data_utf8) html += '<div>OP_RETURN data (text): ' + escHtml(out.op_return_data_utf8) + '</div>';
      html += '<div>Protocol: ' + out.op_return_protocol + '</div>';
    }
    html += '</div>';
  });
  html += '</div></div>';

  html += '</div>';
  c.innerHTML = html;
}

function renderBlockResults(blocks) {
  const c = document.getElementById('report-container');
  let html = '';
  blocks.forEach((block, bi) => {
    if (!block.ok) {
      html += '<div class="error">Block ' + bi + ' error: ' + escHtml(block.error.message) + '</div>';
      return;
    }
    html += '<div class="block-section"><div class="section">';
    html += '<h3>Block: ' + block.block_header.block_hash.slice(0, 16) + '...</h3>';
    html += '<div class="summary">';
    html += stat('Transactions', block.tx_count, '');
    html += stat('Total Fees', formatSats(block.block_stats.total_fees_sats), 'red');
    html += stat('Avg Fee Rate', block.block_stats.avg_fee_rate_sat_vb + ' sat/vB', 'accent');
    html += stat('BIP34 Height', block.coinbase.bip34_height, '');
    html += stat('Timestamp', new Date(block.block_header.timestamp * 1000).toISOString().slice(0, 19), '');
    html += stat('Merkle Valid', block.block_header.merkle_root_valid ? 'Yes' : 'NO', block.block_header.merkle_root_valid ? 'green' : 'red');
    html += '</div>';
    html += '<h4 style="margin:12px 0;color:var(--text2)">Script Type Summary</h4>';
    html += '<div class="summary">';
    for (const [type, count] of Object.entries(block.block_stats.script_type_summary)) {
      html += stat(typeLabel(type), count, '');
    }
    html += '</div>';
    html += '<h4 style="margin:12px 0;color:var(--text2)">Transactions (click to expand)</h4>';
    html += '<div class="block-tx-list">';
    block.transactions.forEach((tx, ti) => {
      html += '<div class="block-tx-item" onclick="toggleBlockTx(this)">';
      html += '<div style="display:flex;justify-content:space-between">';
      html += '<span style="color:var(--accent);font-size:12px">' + (ti === 0 ? 'Coinbase' : 'TX #' + ti) + '</span>';
      html += '<span style="color:var(--text2);font-size:12px">' + tx.fee_sats + ' sats fee</span>';
      html += '</div>';
      html += '<div style="font-size:11px;color:var(--text2);margin-top:4px">' + tx.txid.slice(0, 24) + '...</div>';
      html += '<div class="tech-details" style="margin-top:8px">';
      html += '<div>Size: ' + tx.size_bytes + ' bytes | Weight: ' + tx.weight + ' WU | vBytes: ' + tx.vbytes + '</div>';
      html += '<div>Inputs: ' + tx.vin.length + ' | Outputs: ' + tx.vout.length + '</div>';
      tx.vout.forEach(v => {
        html += '<div style="margin-left:10px">Out #' + v.n + ': ' + v.value_sats + ' sats [' + typeLabel(v.script_type) + ']</div>';
      });
      html += '</div></div>';
    });
    html += '</div></div></div>';
  });
  c.innerHTML = html;
}

function toggleBlockTx(el) {
  const details = el.querySelector('.tech-details');
  if (details) details.classList.toggle('visible');
}

function toggleTech() {
  document.getElementById('tech-section').classList.toggle('visible');
}

function stat(label, value, colorClass) {
  return '<div class="stat"><div class="label">' + label + '</div><div class="value ' + colorClass + '">' + value + '</div></div>';
}
</script>
</body>
</html>`;
}
