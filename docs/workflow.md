# Assessment workflow

Only assess domains and send test messages when authorised to do so.

## DNS review

```bash
email-audit -D example.com
```

The tool queries SPF, common DKIM selectors, DMARC, MTA-STS and TLS-RPT, and
retrieves the MTA-STS policy over HTTPS. An interactive terminal shows progress
through these five checks; redirected output does not include a progress bar.

Failure to discover a common DKIM selector does not establish that DKIM is
absent. DNS timeouts, resolver failures and undecodable responses are 
inconclusive, not evidence that a record is missing. Retry the affected checks.

By default, the terminal shows one concise status line per check with its key
configuration value. Use `--verbose` to display full records, observations and
detailed email-sample evidence.

## Email sample

```bash
email-audit -D example.com --email sample.eml
```

An `.eml` or `.msg` sample adds authentication evidence. If a DKIM selector
and signing domain are present in the first signature, the selector is queried
for that signing domain, which may differ from the target.

Authentication results are taken from the first `Authentication-Results`
header, not independently verified. Supply a message from a trusted receiving
system. Conflicting results for the same method are reported as unknown; the
tool does not establish which signature a reported DKIM result refers to. If
the header omits its authentication-service identifier, the first method is
read when it includes an authentication property; an ambiguous first field is
not treated as a result.

The spoofing test displays a concise outcome by default. Use `--verbose` to
show the sender, recipient, subject and full impact details.

## Controlled spoofing

```bash
email-audit -D example.com --spoof recipient@example.com
```

The message uses `ceo@<domain>` as its sender and is submitted through the
local SMTP relay. If no relay responds and the session is interactive, the
tool can offer to start Postfix on Linux after confirmation; this may require
`sudo`. 

If startup is declined, unavailable or unsuccessful, the spoofing test is
skipped. Submission is not proof of delivery: confirm delivery at the recipient
when prompted. Postfix started by the tool is stopped when the assessment ends,
including on errors. 

The technical report includes a controlled spoofing assessment only when
delivery is confirmed. An unconfirmed attempt is summarised separately, without
assuming that the recipient blocked the message.

If an SMTP relay was already running, the tool asks whether to stop the local 
Postfix service; without confirmation it is left running. Messages still queued 
when Postfix is stopped may not be delivered until it is started again.

## Output

Files are written to an `email-audit` directory within the current directory.
Each assessment uses the same local timestamp (`YYYYMMDD-HHMMSS-microseconds`)
for its report and findings, for example:

- `<domain>-<timestamp>.html`: a self-contained report with control assessments,
  executive summary, technical commentary and recommendations. Use the
  per-section or combined copy controls to copy the report narrative as
  Markdown; clipboard access depends on browser permissions. The technical
  commentary includes retrieved DNS records and the MTA-STS HTTPS policy as
  evidence when available.
- `<domain>-<timestamp>.json`: findings, by default.

When an email sample is supplied, its SPF, DKIM and DMARC authentication
results are included in a concise terminal line. With `--verbose`, the tool
also displays configuration and authentication evidence tables. Long records
wrap to fit the terminal; the underlying values are unchanged.

## Reporting definitions

Finding descriptions are maintained in `email_audit/data/findings.yaml`. Report 
narratives, control definitions and references are in `narratives.yaml` and 
`reference.yaml` in the same directory.

The Python code determines which definitions apply. These packaged files are
intended for maintainers; assessment rules remain in Python.