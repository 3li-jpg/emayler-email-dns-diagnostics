// Provider-neutral email DNS diagnostics for GitHub Actions.
//
// Wraps checkDomain from @emayler/diagnostics. The action judges any
// domain on its own records (MX, SPF, DMARC, and DKIM when a selector is
// supplied) without expecting any one provider. No Emayler account is
// needed and no credentials are read.
//
// A DNS result is not proof of inbox placement. See README.md.

import { appendFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const CHECK_NAMES = [
  ['mx', 'MX'],
  ['spf', 'SPF'],
  ['dkim', 'DKIM'],
  ['dmarc', 'DMARC'],
];

function toWriter(target, fallback) {
  if (typeof target === 'function') {
    return (text) => target(text);
  }
  if (Array.isArray(target)) {
    return (text) => {
      target.push(text);
    };
  }
  if (target && typeof target.write === 'function') {
    return (text) => target.write(text);
  }
  return fallback;
}

// GitHub Actions exposes inputs as INPUT_<NAME> with hyphens preserved
// (INPUT_DKIM-SELECTOR), while shells and tests often use underscores
// (INPUT_DKIM_SELECTOR). Read the hyphenated name first, then the
// underscore name, and return the first non-empty value.
export function getInputValue(env, names) {
  for (const name of names) {
    const value = env?.[name];
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      return String(value).trim();
    }
  }
  return '';
}

export function parseFailOnUnknown(raw) {
  const value = String(raw ?? '').trim().toLowerCase();
  if (value === '' || value === 'false' || value === '0' || value === 'no') {
    return false;
  }
  if (value === 'true' || value === '1' || value === 'yes') {
    return true;
  }
  throw new Error(`Invalid fail-on-unknown value "${raw}". Use true or false.`);
}

export function getDetectedProvider(report) {
  const provider = report?.detectedProvider ?? report?.provider;
  return provider ? String(provider) : 'unknown';
}

// Overall status is "fail" when any check fails, or when failOnUnknown is
// set and any check is "unknown". Unknowns pass by default because a
// missing DKIM selector, for example, is not proof that DKIM is absent.
export function getOverallStatus(report, failOnUnknown) {
  const statuses = CHECK_NAMES.map(([key]) => report?.checks?.[key]?.status);
  if (statuses.includes('fail')) {
    return 'fail';
  }
  if (failOnUnknown && statuses.includes('unknown')) {
    return 'fail';
  }
  return 'pass';
}

function escapeTableCell(text) {
  return String(text ?? '')
    .replace(/\r?\n/g, ' ')
    .replace(/\|/g, '\\|');
}

export function formatStepSummary(report, overallStatus) {
  const lines = [
    '## Emayler Email DNS Diagnostics',
    '',
    `Domain: **${report?.domain ?? ''}**`,
    '',
    `Detected provider: ${getDetectedProvider(report)} | Overall: ${overallStatus} | Checked at: ${report?.checkedAt ?? ''}`,
    '',
    '| Check | Status | Detail |',
    '| --- | --- | --- |',
  ];
  for (const [key, label] of CHECK_NAMES) {
    const check = report?.checks?.[key] ?? {};
    lines.push(
      `| ${label} | ${check.status ?? 'unknown'} | ${escapeTableCell(check.detail)} |`,
    );
  }
  if (report?.summary) {
    lines.push('', String(report.summary));
  }
  lines.push(
    '',
    'A DNS result is not proof of inbox placement. This check is provider-neutral and works with any email provider.',
    '',
  );
  return lines.join('\n');
}

export function buildGithubOutput(report, overallStatus) {
  const json = JSON.stringify(report);
  let delimiter = 'emayler-diagnostics-report';
  while (json.includes(delimiter)) {
    delimiter = `${delimiter}-x`;
  }
  return [
    `status=${overallStatus}`,
    `provider=${getDetectedProvider(report)}`,
    `report-json<<${delimiter}`,
    json,
    delimiter,
    '',
  ].join('\n');
}

export function formatConsoleSummary(report, overallStatus) {
  const lines = [
    'Emayler Email DNS Diagnostics',
    `Domain: ${report?.domain ?? ''}`,
    `Provider: ${getDetectedProvider(report)}`,
  ];
  for (const [key, label] of CHECK_NAMES) {
    const check = report?.checks?.[key] ?? {};
    const status = check.status ?? 'unknown';
    lines.push(
      check.detail
        ? `${label}: ${status} - ${check.detail}`
        : `${label}: ${status}`,
    );
  }
  if (report?.summary) {
    lines.push(`Summary: ${report.summary}`);
  }
  lines.push(`Result: ${overallStatus}`);
  return `${lines.join('\n')}\n`;
}

// Load checkDomain from the published package when available, then from
// the in-repo build at packages/diagnostics/dist/index.js. Tests inject
// checkDomainFn and never reach this loader, so they need no network.
async function loadDefaultCheckDomain() {
  const errors = [];
  try {
    const mod = await import('@emayler/diagnostics');
    if (typeof mod.checkDomain === 'function') {
      return mod.checkDomain;
    }
    errors.push('@emayler/diagnostics does not export checkDomain');
  } catch (error) {
    errors.push(error instanceof Error ? error.message : String(error));
  }
  try {
    const localUrl = new URL(
      '../../../packages/diagnostics/dist/index.js',
      import.meta.url,
    );
    const mod = await import(localUrl.href);
    if (typeof mod.checkDomain === 'function') {
      return mod.checkDomain;
    }
    errors.push(
      'packages/diagnostics/dist/index.js does not export checkDomain',
    );
  } catch (error) {
    errors.push(error instanceof Error ? error.message : String(error));
  }
  throw new Error(
    `Could not load @emayler/diagnostics. Install the @emayler/diagnostics package or build packages/diagnostics first. Details: ${errors.join(' | ')}`,
  );
}

/**
 * Run the action once and return the process exit code.
 *
 * Exit codes: 0 = pass, 1 = fail (or unknown when fail-on-unknown is
 * true), 2 = invalid input or action error. Unit tests can call this
 * with a fake checkDomainFn and in-memory stdout/stderr writers, so no
 * network access is needed.
 */
export async function runAction({
  env = process.env,
  checkDomainFn,
  stdout,
  stderr,
} = {}) {
  const writeStdout = toWriter(stdout, (text) => process.stdout.write(text));
  const writeStderr = toWriter(stderr, (text) => process.stderr.write(text));
  const sourceEnv = env ?? {};

  const domain = getInputValue(sourceEnv, ['INPUT_DOMAIN']);
  const dkimSelector = getInputValue(sourceEnv, [
    'INPUT_DKIM-SELECTOR',
    'INPUT_DKIM_SELECTOR',
  ]);
  const failOnUnknownRaw = getInputValue(sourceEnv, [
    'INPUT_FAIL-ON-UNKNOWN',
    'INPUT_FAIL_ON_UNKNOWN',
  ]);

  if (!domain) {
    writeStderr(
      'Error: Missing required input "domain". Set inputs.domain to a domain such as example.com.\n',
    );
    return 2;
  }

  let failOnUnknown;
  try {
    failOnUnknown = parseFailOnUnknown(failOnUnknownRaw);
  } catch (error) {
    writeStderr(
      `Error: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    return 2;
  }

  let report;
  try {
    const checkDomain = checkDomainFn ?? (await loadDefaultCheckDomain());
    report = await checkDomain({
      domain,
      dkimSelector: dkimSelector || undefined,
    });
  } catch (error) {
    writeStderr(
      `Error: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    return 2;
  }

  if (!report || typeof report !== 'object') {
    writeStderr('Error: The diagnostics check did not return a report.\n');
    return 2;
  }

  const overallStatus = getOverallStatus(report, failOnUnknown);

  const githubOutputPath = getInputValue(sourceEnv, ['GITHUB_OUTPUT']);
  const githubSummaryPath = getInputValue(sourceEnv, ['GITHUB_STEP_SUMMARY']);
  try {
    if (githubOutputPath) {
      await appendFile(
        githubOutputPath,
        buildGithubOutput(report, overallStatus),
        'utf8',
      );
    }
    if (githubSummaryPath) {
      await appendFile(
        githubSummaryPath,
        formatStepSummary(report, overallStatus),
        'utf8',
      );
    }
  } catch (error) {
    writeStderr(
      `Error: Could not write GitHub Actions output files: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    return 2;
  }

  writeStdout(formatConsoleSummary(report, overallStatus));
  return overallStatus === 'pass' ? 0 : 1;
}

const isMainModule =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainModule) {
  try {
    process.exitCode = await runAction({ env: process.env });
  } catch (error) {
    console.error(
      `Error: ${error instanceof Error ? error.message : String(error)}`,
    );
    process.exitCode = 2;
  }
}