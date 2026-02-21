#!/usr/bin/env node
/**
 * CLI entry point for Chain Lens.
 * Usage:
 *   cli.sh <fixture.json>                         # single-transaction mode
 *   cli.sh --block <blk*.dat> <rev*.dat> <xor.dat>  # block mode
 */
import { readFileSync, mkdirSync, writeFileSync } from 'fs';
import { parseTransaction } from './tx-parser.js';
import { analyzeTransaction, type Prevout, type Fixture, type Report } from './tx-analyzer.js';
import { analyzeBlock } from './block-parser.js';

function main() {
  const args = process.argv.slice(2);

  if (args.length === 0) {
    console.error('Usage: cli.sh <fixture.json> OR cli.sh --block <blk.dat> <rev.dat> <xor.dat>');
    process.exit(1);
  }

  // Block mode
  if (args[0] === '--block') {
    if (args.length < 4) {
      console.error('Usage: cli.sh --block <blk*.dat> <rev*.dat> <xor.dat>');
      process.exit(1);
    }
    const blkPath = args[1];
    const revPath = args[2];
    const xorPath = args[3];

    try {
      const results = analyzeBlock(blkPath, revPath, xorPath);
      mkdirSync('out', { recursive: true });

      for (const result of results) {
        if (result.ok && result.mode === 'block') {
          const blockHash = result.block_header.block_hash;
          writeFileSync(`out/${blockHash}.json`, JSON.stringify(result, null, 2));
        } else {
          // Error result — write to a generic error file or just fail
          console.error(JSON.stringify(result, null, 2));
          process.exit(1);
        }
      }
      process.exit(0);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      const errorReport = {
        ok: false,
        error: { code: 'BLOCK_PARSE_ERROR', message: msg },
      };
      console.error(JSON.stringify(errorReport, null, 2));
      process.exit(1);
    }
  }

  // Single-transaction mode
  const fixturePath = args[0];
  try {
    const fixtureContent = readFileSync(fixturePath, 'utf-8');
    const fixture: Fixture = JSON.parse(fixtureContent);

    if (!fixture.raw_tx || !fixture.prevouts || !fixture.network) {
      throw new Error('Invalid fixture: missing raw_tx, prevouts, or network');
    }

    const tx = parseTransaction(fixture.raw_tx);
    const report = analyzeTransaction(tx, fixture.prevouts, fixture.network);

    mkdirSync('out', { recursive: true });

    if (report.ok) {
      const filename = `out/${report.txid}.json`;
      const json = JSON.stringify(report, null, 2);
      writeFileSync(filename, json);

      // Single-tx mode (no "mode" field in fixture) -> also print to stdout
      if (!('mode' in fixture)) {
        console.log(json);
      }
      process.exit(0);
    } else {
      console.error(JSON.stringify(report, null, 2));
      process.exit(1);
    }
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    const errorReport = {
      ok: false,
      error: { code: 'INVALID_TX', message: msg },
    };
    console.error(JSON.stringify(errorReport, null, 2));
    process.exit(1);
  }
}

main();
