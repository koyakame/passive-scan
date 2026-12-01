# Loop Prevention & Token Control

## 2-Strike Circuit Breaker (Hard Stop)
STOP work immediately and escalate to the user if ANY of the following occurs:
- **2 failed attempts** to fix the same error or edit the same file without progress.
- **2 consecutive failures** of the same command or test.
- **2 web searches** fail to yield a clear specification.
- Error messages remain unchanged or root cause is unclear.

## Escalation Report Format
When stopped by the 2-Strike Rule, output ONLY these 5 bullets:
1. **Attempted**: Actions taken (1–2 lines).
2. **Result**: Exact error or blocker.
3. **Root Hypothesis**: Most likely cause.
4. **Needed**: Specific input, file, or permission required from user.
5. **Next Step**: Single recommended action.

## Token Hygiene
- Fix one issue per iteration; NEVER bundle unrelated changes.
- Rely on concise CLI outputs; never dump verbose logs or full file contents into chat.
- NEVER make speculative edits ("just in case").