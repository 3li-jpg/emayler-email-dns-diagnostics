import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runAction } from '../src/run.mjs';

function makeReport(overrides = {}) {
  const checks = {
    mx: { status: 'pass', detail: 'MX records found: 10 mail.example.com.' },
    spf: { status: 'pass', detail: 'SPF record found: v=spf1 -all' },
    dkim: {
      status: 'pass',
      detail: 'DKIM key found at google._domainkey.example.com.',
    },
    dmarc: {
      status: 'pass',
      detail: 'DMARC record found: v=DMARC1; p=none;',
    },
    ...(overrides.checks ?? {}),
  };
  return {
    domain: overrides.domain ?? 'example.com',
    checks,
    detectedProvider: overrides.detectedProvider ?? 'Example Provider',
    summary:
      overrides.summary ??
      'All DNS checks passed for example.com. Detected provider: Example Provider.',
    checkedAt: overrides.checkedAt ?? '2026-12-06T00:00:00.000Z',
  };
}

function captureWriters() {
  const stdoutChunks = [];
  const stderrChunks = [];
  return {
    stdout: (text) => stdoutChunks.push(text),
    stderr: (text) => stderrChunks.push(text),
    stdoutText: () => stdoutChunks.join(''),
    stderrText: () => stderrChunks.join(''),
  };
}

function parseGithubOutput(text) {
  const lines = text.split('\n');
  const outputs = {};
  let index = 0;
  while (index < lines.length) {
    const line = lines[index];
    const heredoc = line.match(/^report-json<<(.+)$/);
    if (heredoc) {
      const delimiter = heredoc[1];
      const body = [];
      index += 1;
      while (index < lines.length && lines[index] !== delimiter) {
        body.push(lines[index]);
        index += 1;
      }
      outputs['report-json'] = JSON.parse(body.join('\n'));
    } else if (line.includes('=')) {
      const sep = line.indexOf('=');
      outputs[line.slice(0, sep)] = line.slice(sep + 1);
    }
    index += 1;
  }
  return outputs;
}

async function withTempDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), 'emayler-action-test-'));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

describe('runAction', () => {
  test('passing domain exits 0 and writes outputs and step summary', async () => {
    await withTempDir(async (dir) => {
      const outputPath = join(dir, 'github-output.txt');
      const summaryPath = join(dir, 'github-summary.md');
      const report = makeReport();
      let receivedOptions;
      const writers = captureWriters();
      const code = await runAction({
        env: {
          INPUT_DOMAIN: 'example.com',
          INPUT_DKIM_SELECTOR: 'google',
          INPUT_FAIL_ON_UNKNOWN: 'false',
          GITHUB_OUTPUT: outputPath,
          GITHUB_STEP_SUMMARY: summaryPath,
        },
        checkDomainFn: async (options) => {
          receivedOptions = options;
          return report;
        },
        stdout: writers.stdout,
        stderr: writers.stderr,
      });

      assert.equal(code, 0);
      assert.deepEqual(receivedOptions, {
        domain: 'example.com',
        dkimSelector: 'google',
      });
      assert.equal(writers.stderrText(), '');
      assert.match(writers.stdoutText(), /example\.com/);
      assert.match(writers.stdoutText(), /Result: pass/);

      const outputs = parseGithubOutput(await readFile(outputPath, 'utf8'));
      assert.equal(outputs.status, 'pass');
      assert.equal(outputs.provider, 'Example Provider');
      assert.deepEqual(outputs['report-json'], report);

      const summary = await readFile(summaryPath, 'utf8');
      assert.match(summary, /Emayler Email DNS Diagnostics/);
      assert.match(summary, /\| MX \| pass \|/);
      assert.match(summary, /\| SPF \| pass \|/);
      assert.match(summary, /\| DKIM \| pass \|/);
      assert.match(summary, /\| DMARC \| pass \|/);
      assert.match(summary, /not proof of inbox placement/);
    });
  });

  for (const checkName of ['mx', 'spf', 'dmarc']) {
    test(`failing ${checkName.toUpperCase()} exits 1`, async () => {
      const label = checkName.toUpperCase();
      const report = makeReport({
        checks: {
          [checkName]: { status: 'fail', detail: `${label} check failed.` },
        },
        summary: `1 check failed for example.com: ${label}. Detected provider: Example Provider.`,
      });
      const writers = captureWriters();
      const code = await runAction({
        env: { INPUT_DOMAIN: 'example.com' },
        checkDomainFn: async () => report,
        stdout: writers.stdout,
        stderr: writers.stderr,
      });

      assert.equal(code, 1);
      assert.match(writers.stdoutText(), new RegExp(`${label}: fail`));
      assert.match(writers.stdoutText(), /Result: fail/);
    });
  }

  test('unknown DKIM exits 0 when fail-on-unknown is false', async () => {
    const report = makeReport({
      checks: {
        dkim: {
          status: 'unknown',
          detail:
            'No DKIM selector was supplied, so DKIM was not checked. This is not proof that DKIM is absent.',
        },
      },
      summary:
        'No checks failed for example.com, but one check could not be confirmed: DKIM. Detected provider: Example Provider.',
    });
    let receivedOptions;
    const writers = captureWriters();
    const code = await runAction({
      env: { INPUT_DOMAIN: 'example.com', INPUT_FAIL_ON_UNKNOWN: 'false' },
      checkDomainFn: async (options) => {
        receivedOptions = options;
        return report;
      },
      stdout: writers.stdout,
      stderr: writers.stderr,
    });

    assert.equal(code, 0);
    assert.equal(receivedOptions.domain, 'example.com');
    assert.equal(receivedOptions.dkimSelector, undefined);
    assert.match(writers.stdoutText(), /DKIM: unknown/);
    assert.match(writers.stdoutText(), /Result: pass/);
  });

  test('unknown DKIM exits 1 when fail-on-unknown is true', async () => {
    const report = makeReport({
      checks: {
        dkim: {
          status: 'unknown',
          detail:
            'Could not look up the DKIM record at google._domainkey.example.com.',
        },
      },
    });
    await withTempDir(async (dir) => {
      const outputPath = join(dir, 'github-output.txt');
      const writers = captureWriters();
      const code = await runAction({
        env: {
          INPUT_DOMAIN: 'example.com',
          INPUT_DKIM_SELECTOR: 'google',
          INPUT_FAIL_ON_UNKNOWN: 'true',
          GITHUB_OUTPUT: outputPath,
        },
        checkDomainFn: async () => report,
        stdout: writers.stdout,
        stderr: writers.stderr,
      });

      assert.equal(code, 1);
      const outputs = parseGithubOutput(await readFile(outputPath, 'utf8'));
      assert.equal(outputs.status, 'fail');
      assert.match(writers.stdoutText(), /Result: fail/);
    });
  });

  test('reads hyphenated INPUT_DKIM-SELECTOR and INPUT_FAIL-ON-UNKNOWN', async () => {
    const report = makeReport({
      checks: {
        dkim: { status: 'unknown', detail: 'DKIM could not be confirmed.' },
      },
    });
    let receivedOptions;
    const writers = captureWriters();
    const code = await runAction({
      env: {
        INPUT_DOMAIN: 'example.com',
        'INPUT_DKIM-SELECTOR': 'google',
        'INPUT_FAIL-ON-UNKNOWN': 'true',
      },
      checkDomainFn: async (options) => {
        receivedOptions = options;
        return report;
      },
      stdout: writers.stdout,
      stderr: writers.stderr,
    });

    assert.equal(code, 1);
    assert.deepEqual(receivedOptions, {
      domain: 'example.com',
      dkimSelector: 'google',
    });
  });

  test('missing domain exits 2 without calling the checker', async () => {
    let calls = 0;
    const writers = captureWriters();
    const code = await runAction({
      env: {},
      checkDomainFn: async () => {
        calls += 1;
        return makeReport();
      },
      stdout: writers.stdout,
      stderr: writers.stderr,
    });

    assert.equal(code, 2);
    assert.equal(calls, 0);
    assert.match(writers.stderrText(), /Missing required input "domain"/);
  });

  test('blank domain exits 2 without calling the checker', async () => {
    let calls = 0;
    const writers = captureWriters();
    const code = await runAction({
      env: { INPUT_DOMAIN: '   ' },
      checkDomainFn: async () => {
        calls += 1;
        return makeReport();
      },
      stdout: writers.stdout,
      stderr: writers.stderr,
    });

    assert.equal(code, 2);
    assert.equal(calls, 0);
    assert.match(writers.stderrText(), /Missing required input "domain"/);
  });

  test('invalid domain from the checker exits 2', async () => {
    const writers = captureWriters();
    const code = await runAction({
      env: { INPUT_DOMAIN: 'not a domain' },
      checkDomainFn: async () => {
        throw new Error('Invalid domain: not a domain');
      },
      stdout: writers.stdout,
      stderr: writers.stderr,
    });

    assert.equal(code, 2);
    assert.match(writers.stderrText(), /Invalid domain: not a domain/);
  });

  test('invalid fail-on-unknown value exits 2', async () => {
    let calls = 0;
    const writers = captureWriters();
    const code = await runAction({
      env: { INPUT_DOMAIN: 'example.com', INPUT_FAIL_ON_UNKNOWN: 'maybe' },
      checkDomainFn: async () => {
        calls += 1;
        return makeReport();
      },
      stdout: writers.stdout,
      stderr: writers.stderr,
    });

    assert.equal(code, 2);
    assert.equal(calls, 0);
    assert.match(writers.stderrText(), /Invalid fail-on-unknown value/);
  });
});