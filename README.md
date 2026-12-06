# Emayler Email DNS Diagnostics (GitHub Action)

Provider-neutral MX, SPF, DKIM, and DMARC check for any domain in CI.

This action wraps `@emayler/diagnostics` (`checkDomain`). It works with any email provider (for example Google Workspace, Microsoft 365, Fastmail, or Emayler) and needs no Emayler account and no credentials. The action only reads public DNS records for the domain you name.

A DNS result is not proof of inbox placement. Passing MX, SPF, DKIM, and DMARC records is the entry ticket, not a promise that mail lands in the inbox. Treat a failure as a record to fix, and treat a pass as records present and well formed at check time.

## Usage

```yaml
name: Email DNS diagnostics
on:
  push:
  pull_request:

jobs:
  dns:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Check email DNS for example.com
        id: dns-check
        uses: emayler/email-dns-diagnostics@v1 # Replace with the repository path and tag you pin.
        with:
          domain: example.com
          dkim-selector: google
          fail-on-unknown: 'false'

      - name: Show the detected provider
        if: always()
        run: echo "Provider ${{ steps.dns-check.outputs.provider }} status ${{ steps.dns-check.outputs.status }}"
```

The step writes a markdown summary table to the workflow run summary (`GITHUB_STEP_SUMMARY`) and prints a short summary to the log.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `domain` | Yes | (none) | Domain to check, for example `example.com`. |
| `dkim-selector` | No | `''` (empty) | DKIM selector to look up, for example `google` or `selector1`. Leave empty to skip the DKIM lookup. A missing selector is reported as `unknown`, not as a DKIM failure, because DKIM selectors cannot be listed over DNS. |
| `fail-on-unknown` | No | `'false'` | Set to `'true'` to fail the step when any check is `unknown`. By default unknowns pass when no check has failed. |

## Outputs

| Output | Description |
| --- | --- |
| `status` | Overall result: `'pass'` or `'fail'`. A check fails the step when any of MX, SPF, DKIM, or DMARC is `fail`, or when any check is `unknown` and `fail-on-unknown` is `'true'`. |
| `provider` | Detected mail provider name from the MX hosts, or `'unknown'` when no known provider was detected. |
| `report-json` | The full diagnostics report serialized as JSON (domain, per-check status and detail, detected provider, summary, and check time). |

## Exit codes

- `0`: pass. No check failed (unknowns allowed unless `fail-on-unknown` is `'true'`).
- `1`: fail. A check failed, or a check was unknown while `fail-on-unknown` is `'true'`.
- `2`: invalid input or action error (for example a missing domain).

## Development

The entry point at `src/run.mjs` exports `runAction({ env, checkDomainFn, stdout, stderr })` so tests can run with a fake checker and no network access:

```bash
node --test integrations/github-action/test/run.test.mjs
```

When run as `main` in `action.yml`, the action reads `INPUT_DOMAIN`, `INPUT_DKIM_SELECTOR` (also `INPUT_DKIM-SELECTOR`), and `INPUT_FAIL_ON_UNKNOWN` (also `INPUT_FAIL-ON-UNKNOWN`) from the environment, writes outputs to `GITHUB_OUTPUT`, and writes the markdown table to `GITHUB_STEP_SUMMARY` when those files are set.

At runtime it imports `checkDomain` from `@emayler/diagnostics`, falling back to the in-repo build at `packages/diagnostics/dist/index.js` when running from this repository.

## Notes

- Provider-neutral by design: any concrete MX host passes the MX check, any single valid SPF record passes the SPF check, and any valid DMARC policy (`p=none`, `p=quarantine`, or `p=reject`) passes the DMARC check. The detected provider name is reported for information only.
- DKIM is checked only when you supply `dkim-selector`. Without a selector the DKIM row is `unknown`, which is not proof that DKIM is absent.