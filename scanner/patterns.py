"""
Regex patterns for detecting secrets, credentials, and API keys.
Each pattern has: id, description, regex, severity, and optional validator.
"""

import re

PATTERNS = [
    # ── Cloud Providers ────────────────────────────────────────────────────
    {
        "id": "aws-access-key",
        "description": "AWS Access Key ID",
        "regex": re.compile(r"(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
        "severity": "critical",
    },
    {
        "id": "aws-secret-key",
        "description": "AWS Secret Access Key",
        "regex": re.compile(
            r"(?i)aws[_\-\s\.]{0,4}secret[_\-\s\.]{0,4}(access[_\-\s\.]{0,4})?key[\s]*[=:\"'\s]+([A-Za-z0-9/+]{40})"
        ),
        "severity": "critical",
        "group": 2,
    },
    {
        "id": "gcp-api-key",
        "description": "Google Cloud / Firebase API Key",
        "regex": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "severity": "high",
    },
    {
        "id": "gcp-service-account",
        "description": "Google Cloud Service Account JSON",
        "regex": re.compile(r'"type"\s*:\s*"service_account"'),
        "severity": "critical",
    },
    {
        "id": "gcp-oauth-client",
        "description": "Google OAuth Client Secret",
        "regex": re.compile(r"(?i)google[_\-\s]{0,4}(client[_\-\s]{0,4})?(secret|id)[\s]*[=:\"'\s]+([A-Za-z0-9\-_]{24,})"),
        "severity": "high",
        "group": 3,
    },

    # ── Payment / Fintech ──────────────────────────────────────────────────
    {
        "id": "stripe-secret-key",
        "description": "Stripe Secret Key (live)",
        "regex": re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
        "severity": "critical",
    },
    {
        "id": "stripe-restricted-key",
        "description": "Stripe Restricted Key",
        "regex": re.compile(r"rk_live_[0-9a-zA-Z]{24,}"),
        "severity": "critical",
    },
    {
        "id": "stripe-test-key",
        "description": "Stripe Secret Key (test)",
        "regex": re.compile(r"sk_test_[0-9a-zA-Z]{24,}"),
        "severity": "medium",
    },
    {
        "id": "stripe-publishable-key",
        "description": "Stripe Publishable Key (live)",
        "regex": re.compile(r"pk_live_[0-9a-zA-Z]{24,}"),
        "severity": "low",
    },
    {
        "id": "paypal-braintree",
        "description": "PayPal / Braintree Access Token",
        "regex": re.compile(r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"),
        "severity": "critical",
    },
    {
        "id": "square-access-token",
        "description": "Square Access Token",
        "regex": re.compile(r"sq0atp-[0-9A-Za-z\-_]{22}"),
        "severity": "critical",
    },

    # ── AI / ML Platforms ──────────────────────────────────────────────────
    {
        "id": "openai-api-key",
        "description": "OpenAI API Key",
        "regex": re.compile(r"sk-(?:proj-|[a-zA-Z0-9]{2}-)?[a-zA-Z0-9]{32,}T3BlbkFJ[a-zA-Z0-9]{32,}|sk-[a-zA-Z0-9]{48}|sk-proj-[a-zA-Z0-9\-_]{40,}"),
        "severity": "critical",
    },
    {
        "id": "anthropic-api-key",
        "description": "Anthropic / Claude API Key",
        "regex": re.compile(r"sk-ant-(?:api03-)?[A-Za-z0-9\-_]{40,}"),
        "severity": "critical",
    },
    {
        "id": "huggingface-token",
        "description": "Hugging Face API Token",
        "regex": re.compile(r"hf_[A-Za-z0-9]{34,}"),
        "severity": "high",
    },

    # ── Source Control ─────────────────────────────────────────────────────
    {
        "id": "github-pat-classic",
        "description": "GitHub Personal Access Token (classic)",
        "regex": re.compile(r"ghp_[A-Za-z0-9]{36}"),
        "severity": "critical",
    },
    {
        "id": "github-pat-fine",
        "description": "GitHub Fine-Grained PAT",
        "regex": re.compile(r"github_pat_[A-Za-z0-9_]{82}"),
        "severity": "critical",
    },
    {
        "id": "github-oauth-app",
        "description": "GitHub OAuth App Token",
        "regex": re.compile(r"gho_[A-Za-z0-9]{36}"),
        "severity": "critical",
    },
    {
        "id": "github-actions-token",
        "description": "GitHub Actions Token",
        "regex": re.compile(r"ghs_[A-Za-z0-9]{36}"),
        "severity": "high",
    },
    {
        "id": "github-refresh-token",
        "description": "GitHub Refresh Token",
        "regex": re.compile(r"ghr_[A-Za-z0-9]{36}"),
        "severity": "high",
    },
    {
        "id": "gitlab-pat",
        "description": "GitLab Personal Access Token",
        "regex": re.compile(r"glpat-[A-Za-z0-9\-_]{20}"),
        "severity": "critical",
    },

    # ── Communication / SaaS ───────────────────────────────────────────────
    {
        "id": "sendgrid-api-key",
        "description": "SendGrid API Key",
        "regex": re.compile(r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}"),
        "severity": "high",
    },
    {
        "id": "twilio-account-sid",
        "description": "Twilio Account SID",
        "regex": re.compile(r"AC[a-f0-9]{32}"),
        "severity": "high",
    },
    {
        "id": "twilio-auth-token",
        "description": "Twilio Auth Token",
        "regex": re.compile(
            r"(?i)twilio[_\-\s\.]{0,4}auth[_\-\s\.]{0,4}token[\s]*[=:\"'\s]+([a-f0-9]{32})"
        ),
        "severity": "critical",
        "group": 1,
    },
    {
        "id": "slack-token",
        "description": "Slack API Token",
        "regex": re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,72}"),
        "severity": "critical",
    },
    {
        "id": "slack-webhook",
        "description": "Slack Incoming Webhook URL",
        "regex": re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8}/B[A-Z0-9]{8}/[A-Za-z0-9]{24}"),
        "severity": "high",
    },
    {
        "id": "discord-token",
        "description": "Discord Bot Token",
        "regex": re.compile(r"[MN][A-Za-z0-9]{23}\.[\w\-]{6}\.[\w\-]{27}"),
        "severity": "critical",
    },
    {
        "id": "mailgun-api-key",
        "description": "Mailgun API Key",
        "regex": re.compile(r"key-[0-9a-zA-Z]{32}"),
        "severity": "high",
    },
    {
        "id": "mailchimp-api-key",
        "description": "Mailchimp API Key",
        "regex": re.compile(r"[0-9a-f]{32}-us[0-9]{1,2}"),
        "severity": "high",
    },

    # ── Databases ──────────────────────────────────────────────────────────
    {
        "id": "mongodb-uri",
        "description": "MongoDB Connection URI with credentials",
        "regex": re.compile(r"mongodb(\+srv)?://[^:]+:[^@]+@[^\s\"']+"),
        "severity": "critical",
    },
    {
        "id": "postgres-uri",
        "description": "PostgreSQL Connection URI with credentials",
        "regex": re.compile(r"postgres(?:ql)?://[^:]+:[^@]+@[^\s\"']+"),
        "severity": "critical",
    },
    {
        "id": "mysql-uri",
        "description": "MySQL Connection URI with credentials",
        "regex": re.compile(r"mysql://[^:]+:[^@]+@[^\s\"']+"),
        "severity": "critical",
    },
    {
        "id": "redis-uri",
        "description": "Redis URI with password",
        "regex": re.compile(r"redis://:[^@]+@[^\s\"']+"),
        "severity": "high",
    },

    # ── Auth / JWT ─────────────────────────────────────────────────────────
    {
        "id": "jwt-secret",
        "description": "JWT / Auth Secret in config",
        "regex": re.compile(
            r"(?i)(jwt[_\-\s\.]{0,4}secret|auth[_\-\s\.]{0,4}secret|secret[_\-\s\.]{0,4}key)[\s]*[=:\"'\s]+([\"']?)([A-Za-z0-9+/=_\-]{16,})\2"
        ),
        "severity": "high",
        "group": 3,
    },
    {
        "id": "jwt-token",
        "description": "Encoded JWT Token (3-part base64)",
        "regex": re.compile(r"eyJ[A-Za-z0-9\-_=]+\.eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+"),
        "severity": "medium",
    },
    {
        "id": "rsa-private-key",
        "description": "RSA / EC Private Key (PEM)",
        "regex": re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----"),
        "severity": "critical",
    },
    {
        "id": "certificate-password",
        "description": "Certificate / PFX password in config",
        "regex": re.compile(
            r"(?i)(pfx|pkcs12|cert)[_\-\s\.]{0,4}(pass(word|phrase)?)[\s]*[=:\"'\s]+([\"']?)(\S+)\5"
        ),
        "severity": "high",
        "group": 6,
    },

    # ── Generic Secrets ────────────────────────────────────────────────────
    {
        "id": "generic-password",
        "description": "Generic password assignment",
        "regex": re.compile(
            r"(?i)(?:^|[\"'\s;,{(\[])(?:password|passwd|pwd|pass)[\s]*[=:\"'\s]+([\"'])(?P<secret>[^\1]{6,})\1"
        ),
        "severity": "medium",
        "group": "secret",
    },
    {
        "id": "generic-api-key",
        "description": "Generic API key assignment",
        "regex": re.compile(
            r"(?i)(?:api[_\-]?key|apikey|api[_\-]?secret|access[_\-]?key)[\s]*[=:\"'\s]+([\"']?)([A-Za-z0-9+/=_\-]{16,})\1"
        ),
        "severity": "medium",
        "group": 2,
    },
    {
        "id": "generic-token",
        "description": "Generic token assignment",
        "regex": re.compile(
            r"(?i)(?:^|[\"'\s;,{(\[])(?:token|secret_token|access_token|auth_token)[\s]*[=:\"'\s]+([\"'])([^'\"\s]{16,})\1"
        ),
        "severity": "medium",
        "group": 2,
    },

    # ── Infrastructure / DevOps ────────────────────────────────────────────
    {
        "id": "docker-hub-password",
        "description": "Docker Hub password in config",
        "regex": re.compile(r"(?i)docker[_\-\s\.]{0,4}(hub[_\-\s\.]{0,4})?password[\s]*[=:\"'\s]+(\S+)"),
        "severity": "high",
        "group": 2,
    },
    {
        "id": "npm-auth-token",
        "description": "NPM Auth Token",
        "regex": re.compile(r"//registry\.npmjs\.org/:_authToken=[A-Za-z0-9\-_]{36}"),
        "severity": "high",
    },
    {
        "id": "pypi-token",
        "description": "PyPI Upload Token",
        "regex": re.compile(r"pypi-[A-Za-z0-9\-_]{80,}"),
        "severity": "high",
    },
    {
        "id": "heroku-api-key",
        "description": "Heroku API Key",
        "regex": re.compile(r"(?i)heroku[_\-\s\.]{0,4}api[_\-\s\.]{0,4}key[\s]*[=:\"'\s]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
        "severity": "high",
        "group": 1,
    },
    {
        "id": "digitalocean-pat",
        "description": "DigitalOcean Personal Access Token",
        "regex": re.compile(r"dop_v1_[A-Za-z0-9]{64}"),
        "severity": "critical",
    },
    {
        "id": "azure-storage",
        "description": "Azure Storage Account Key",
        "regex": re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{86}=="),
        "severity": "critical",
    },

    # ── Misc ───────────────────────────────────────────────────────────────
    {
        "id": "ssh-private-key",
        "description": "SSH Private Key",
        "regex": re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"),
        "severity": "critical",
    },
    {
        "id": "telegram-bot-token",
        "description": "Telegram Bot API Token",
        "regex": re.compile(r"[0-9]{9}:[A-Za-z0-9_\-]{35}"),
        "severity": "high",
    },
    {
        "id": "shopify-token",
        "description": "Shopify Access Token",
        "regex": re.compile(r"shpat_[A-Za-z0-9]{32}|shpss_[A-Za-z0-9]{32}"),
        "severity": "critical",
    },
    {
        "id": "datadog-api-key",
        "description": "Datadog API Key",
        "regex": re.compile(r"(?i)datadog[_\-\s\.]{0,4}api[_\-\s\.]{0,4}key[\s]*[=:\"'\s]+([A-Za-z0-9]{32})"),
        "severity": "high",
        "group": 1,
    },
]

# ── Known-safe allowlist patterns (skip these matches) ────────────────────
ALLOWLIST_PATTERNS = [
    re.compile(r"(?i)example|placeholder|your[_\-]?key|insert[_\-]?key|dummy|fake|sample|test|xxx+|<[^>]+>|\$\{[^}]+\}|%\([^)]+\)s|\{\{[^}]+\}\}"),
    re.compile(r"(?i)sk-test|pk-test"),
    re.compile(r"AKIA(?:IOSFODNN7EXAMPLE|EXAMPLE)"),
    re.compile(r"^#"),  # comment lines
]

# File extensions to skip entirely
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".mp4", ".mp3", ".wav", ".avi", ".mov",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".obj", ".class",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".ttf", ".woff", ".woff2", ".eot",
    ".lock",  # package lock files are noisy and rarely have real secrets
    ".min.js", ".min.css",
    ".pyc", ".pyo", ".pyd",
}

# File/path patterns to skip
SKIP_PATH_PATTERNS = [
    re.compile(r"(?i)(node_modules|vendor|dist|build|\.git)/"),
    re.compile(r"(?i)\.(test|spec)\.(js|ts|py|rb|go)$"),
    re.compile(r"(?i)(test|spec|mock|fixture|example|sample)s?/"),
    re.compile(r"(?i)__pycache__/"),
    re.compile(r"(?i)\.egg-info/"),
]

# High-risk file names (always scan these first / flag in report)
HIGH_RISK_FILENAMES = {
    ".env", ".env.local", ".env.production", ".env.staging",
    "secrets.yaml", "secrets.yml", "secrets.json",
    "credentials", "credentials.json", "credentials.yml",
    "config.yaml", "config.yml", "config.json",
    ".npmrc", ".pypirc", ".netrc", ".aws/credentials",
    "id_rsa", "id_ecdsa", "id_ed25519",
    "keystore.jks", "keystore.p12",
}
