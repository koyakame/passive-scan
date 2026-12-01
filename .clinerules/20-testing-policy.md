# Testing Policy

## Purpose
Prevent token waste from unsolicited test generation and repetitive test loops. Verify only what matters.

## When to Create Tests
Create new tests ONLY when:
- Explicitly requested by the user.
- Modifying critical business logic, financial calculations, permissions, state transitions, or data transformations.
- Fixing a bug where a regression test is essential to prevent recurrence.

## When NOT to Create Tests
NEVER create tests for:
- UI/CSS styling, copy, comments, formatting, or pure renames.
- Config files, documentation, or type-only adjustments.
- Unfinalized prototypes or code already covered by existing tests.

## Scope & Execution Limits
- Limit new tests to **1–3 cases max** (1 happy path + 1 critical failure/edge case).
- NEVER build large mocks, complex fixtures, or heavy test harnesses unless requested.
- Run tests **MAX 1 time** after implementation.
- **2-Strike Stop**: If a test fails twice on the same issue, STOP immediately and report to the user.