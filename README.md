# Frontguard CLI

Frontguard by Pubflow CLI scans frontend builds, public URLs, localhost apps, HAR files, and interactive browser traffic for client-side exposure risks.

It includes the same defensive platform-aware direction as the extension: WordPress/WooCommerce, Shopify, no-code builders, CMS assets, commerce fields, Replit/dev-hosting signals, and third-party script surface are reported as review context rather than exploit claims.

## Commands

```bash
frontguard start
fguard start
frontguard scan ./dist
frontguard scan http://localhost:3000
frontguard scan-har ./session.har
frontguard deep-scan http://localhost:3000
frontguard report report.json --markdown
frontguard rules list
frontguard init
```

`frontguard start` opens a friendly guided wizard for normal scans, deep active scans, HAR files, saved reports, output formats, third-party evidence, and CI behavior.

## Deep Scan

`deep-scan` opens a browser with Playwright and captures request/response data while you use the app. Press Enter in the terminal to stop and analyze.

It does not replay requests, submit forms automatically, fuzz endpoints, or mutate data by itself.

Example:

```bash
frontguard deep-scan http://localhost:3000 --copy
```

Flow:

1. The browser opens.
2. Use the app normally.
3. Trigger the flows you want to review.
4. Return to the terminal.
5. Press Enter to stop and analyze.

## Reports

```bash
frontguard scan ./dist --copy
frontguard scan ./dist --json
frontguard scan ./dist --sarif
frontguard scan ./dist --markdown --output frontguard-report.md
frontguard scan ./dist --ci --fail-on high
```

Secret values are masked by default.

## Docs

- [Overview](docs/README.md)
- [Commands](docs/COMMANDS.md)
- [Output formats](docs/OUTPUTS.md)
- [Deep scan](docs/DEEP_SCAN.md)
- [Detection coverage](docs/DETECTION_COVERAGE.md)
- [Verification](docs/VERIFICATION.md)
