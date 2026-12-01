# Git & Change Management Policy

## Change Isolation
- Keep changes atomic and scoped strictly to the current task.
- NEVER mix dependency upgrades, formatting changes, or unrelated refactors into feature/bugfix work.

## Git Commands
- Execute `git commit`, `git push`, `git branch`, `git reset`, or `git checkout` **ONLY when explicitly instructed by the user**.
- Read-only inspection (`git status`, `git diff --stat`) is permitted when necessary.
- NEVER stage or commit `.env*`, credentials, keys, logs, build artifacts, or temporary files.

## Diff Reporting
- After edits, list modified file paths and summarize key changes concisely.
- NEVER reprint entire modified files in chat.