# Debugging Policy

## Diagnosis Before Editing
- NEVER guess-and-patch. Read the exact error message, stack trace, and recent diff first.
- Formulate **1 concrete root-cause hypothesis** before touching any code.
- Gather only the minimum diagnostic output required to confirm or refute that hypothesis.

## Single-Variable Fixes
- Change **1 logical cause per attempt**; never alter multiple configs, dependencies, and code paths simultaneously.
- Do not accept a passing state if the underlying cause remains unexplained.
- Distinguish temporary workarounds from permanent fixes in your report.

## Stop Conditions
Apply the **2-Strike Circuit Breaker** (`40-loop-and-token-control.md`) or stop immediately if debugging requires touching credentials, external APIs, or production data.