# Development & Context Efficiency Policy

## Context Discovery
- Check `memory-bank/` or project summary maps first before scanning directories.
- NEVER read entire large files when only a specific function or section is needed; target exact line ranges.
- NEVER re-read a file already in context unless it was modified externally.

## Coding Standards
- Produce minimal, surgical diffs. Touch ONLY lines required for the task.
- NEVER perform unsolicited refactoring, formatting sweeps, or defensive boilerplate additions on unrelated code.
- Match existing project conventions, types, and error-handling patterns strictly.

## Verification Hierarchy
Verify changes in strict order of lowest token cost:
1. Static inspection & IDE diagnostics (`@problems`).
2. Fast typecheck or linter (e.g., `tsc --noEmit`, `ruff check`) if configured.
3. Minimal targeted test execution (see `20-testing-policy.md`).