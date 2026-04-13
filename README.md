# zaza — Automated Secret & Credential Leak Scanner

> Detect secrets accidentally committed to git — API keys, passwords, tokens, and more.

## What it detects

| Category | Examples |
|---|---|
| Cloud | AWS Access/Secret Keys, GCP API Keys, Azure Storage Keys, DigitalOcean PAT |
| AI / ML | OpenAI, Anthropic/Claude, Hugging Face tokens |
| Payment | Stripe (live/test), Square, PayPal/Braintree |
| Auth | SSH/RSA/EC private keys, JWT secrets, PEM certificates |
| Source control | GitHub PATs (classic + fine-grained), GitLab PATs |
| Communication | Slack tokens, Discord bot tokens, Twilio, SendGrid, Mailgun |
| Databases | MongoDB, PostgreSQL, MySQL, Redis URIs with credentials |
| DevOps | Docker Hub, npm auth tokens, PyPI tokens, Heroku API keys |
| Generic | High-entropy strings on `password=`, `api_key=`, `token=` lines (Shannon entropy) |

**50+ named patterns + entropy analysis** covering over 30 secret types.

## Quick start

```bash
# Scan current directory
python zaza.py

# Scan a specific repo
python zaza.py /path/to/repo

# Scan full git history (catches deleted secrets too)
python zaza.py --git

# Pre-commit: scan only what is staged
python zaza.py --staged

# Single file
python zaza.py --file .env.production

# Export to JSON
python zaza.py --format json --output findings.json

# Export SARIF (GitHub Advanced Security / VS Code)
python zaza.py --format sarif --output results.sarif
```

## Install as a git pre-commit hook

```bash
# Blocks any commit that contains secrets
python install_hook.py /path/to/your/repo
```

The hook runs automatically on every `git commit`. If secrets are detected the commit is **blocked** with a clear message.

## All options

```
positional arguments:
  PATH                  Directory or file to scan (default: current directory)

scan mode:
  --git                 Scan full git history (all commits, all branches)
  --staged              Scan staged files only (pre-commit mode)
  --file FILE           Scan a single file

git options:
  --branch BRANCH       Limit git history scan to a specific branch
  --max-commits N       Stop after N commits

output:
  --format {terminal,json,sarif}   Output format (default: terminal)
  --output FILE                    Write to file instead of stdout
  --no-color                       Disable ANSI colours
  --no-redact                      Show full secret values (use carefully!)
  --quiet / -q                     Suppress progress, only print findings
  --verbose / -v                   Print every file being scanned

filtering:
  --severity LEVEL      Only report at or above: critical|high|medium|low|info
  --ignore PATTERN      Skip paths matching glob pattern (repeatable)
  --rule RULE_ID        Only run specific rules (repeatable)
  --exclude-rule ID     Skip specific rules (repeatable)
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No secrets found |
| 1 | Secrets found |
| 2 | Error (bad arguments, not a repo, etc.) |

## Architecture

```
zaza/
├── zaza.py              # CLI entry point
├── install_hook.py      # Git pre-commit hook installer
└── scanner/
    ├── patterns.py      # 50+ regex patterns for named secret types
    ├── entropy.py       # Shannon entropy analysis for generic secrets
    ├── engine.py        # Core line scanner, deduplication, allowlisting
    ├── file_scanner.py  # Filesystem walker with binary/size guards
    ├── git_scanner.py   # Git history + staged file scanner
    └── reporter.py      # Terminal / JSON / SARIF output formatters
```

## False positives

Add a `.zaignore` file at the repo root (same syntax as `.gitignore`) to skip paths.

Values containing `example`, `placeholder`, `your_key`, `dummy`, `fake`, `sample`,
`xxx`, template variables like `${VAR}`, `{{VAR}}`, or `%(VAR)s` are automatically
skipped.

To skip a specific rule:
```bash
python zaza.py --exclude-rule generic-password --exclude-rule jwt-token
```

## CI integration (GitHub Actions)

```yaml
- name: Scan for secrets
  run: python zaza.py --format sarif --output zaza.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: zaza.sarif
```
