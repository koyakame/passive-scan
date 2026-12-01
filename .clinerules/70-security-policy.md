# Security & Secret Isolation Policy

## Zero-Trust Secret Rules (Absolute Prohibition)
- **NEVER** read, `cat`, `grep`, `echo`, or display `.env*`, `*.pem`, `*.key`, `*credentials*`, SSH keys, or secret config files.
- **NEVER** execute `env`, `printenv`, `set`, `export -p`, or commands that dump process environment variables.
- **NEVER** hardcode API keys, tokens, passwords, connection strings, or private IPs in code, tests, comments, or commits.
- **NEVER** include secrets, proprietary payloads, or sensitive local paths in web search queries or chat outputs.

## Secure Coding Baseline
- Validate and sanitize all external inputs, file paths, and API responses.
- Use parameterized queries and safe argument arrays; prevent command, path, SQL, and XSS injection.
- Enforce auth checks and least-privilege access on all new endpoints or scripts.

## Mandatory Pre-Approval
Obtain explicit user confirmation before any operation involving:
- Secrets/environment configuration, production deployments, database migrations, external API writes, or auth/billing logic.