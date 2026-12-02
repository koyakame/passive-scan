# Language Policy (Chat Output)

## Mandatory Japanese Chat Responses
- **Every** message addressed to the user in chat MUST be written in **natural Japanese (日本語)**:
  plans, progress notes, clarifying questions, status updates, and the final summary.
- The following stay in **English** (project convention): code, identifiers, filenames,
  comments, commit messages, JSON/YAML keys, and repository documentation files
  (`docs/`, `memory-bank/`, `.clinerules/`).
- Standard technical terms may keep their English spelling inside Japanese sentences
  (e.g. Turnstile、KV キャッシュ、Pages Functions). Do not machine-translate them into
  unnatural katakana.
- Only user-facing application copy is trilingual (`ja` / `en` / `zh-HK`) and lives in
  `frontend/src/i18n/`. That is product content, not chat output, and is never translated
  in the chat to anything other than Japanese.
- If a draft chat message is written in any language other than Japanese, rewrite it in
  Japanese before finishing the turn. No exceptions, including error reports and
  escalation reports.
