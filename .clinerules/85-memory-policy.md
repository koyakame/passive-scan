## Memory & Knowledge Graph Protocol

### 1. Project Memory (`memory-bank/`)
- **Session Start**: Read `memory-bank/activeContext.md` first. Read `techContext.md` and `progress.md` ONLY if architectural constraints or past milestones are unclear.
- **Session End (Before New Task)**: When an atomic feature or bugfix is complete, update `memory-bank/activeContext.md` (strictly <= 15 lines) and check off completed items in `progress.md`.
- **Constraint**: NEVER store secrets, API keys, passwords, or private IPs in `memory-bank/`.

### 2. Cross-Project Knowledge Graph (`memory` MCP)
- **When to Query (`search_nodes`)**: Query ONLY when encountering a non-trivial environment/library error or configuring cross-project infrastructure (e.g., Cloudflare, Astro, Remotion, Docker). Do NOT query on every turn.
- **When to Record (`create_entities` / `add_observations`)**: Record ONLY reusable, hard-won technical fixes or architectural patterns upon solving a difficult bug—never trivial edits.