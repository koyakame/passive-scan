# Web Research Policy

## Tool Constraint
- Use ONLY the configured local **SearXNG MCP** tool for web searches.
- NEVER use `use_browser` or fetch raw full-page HTML unless explicitly instructed by the user.

## When to Search
Search ONLY when local files cannot resolve:
- Current library/API breaking changes, versions, or exact signatures.
- Security advisories, compatibility constraints, or external service errors.
- Explicit user requests for external investigation.

## When NOT to Search
NEVER search for:
- Standard language features, general design patterns, or problems solvable via existing codebase/dependencies.
- Speculative "best practices" when the current approach already works.

## Hard Budget
- **MAX 2 web searches per task** (1 initial query + max 1 refined retry).
- State the exact fact you need in 1 sentence before searching.
- Report only the adopted conclusion and its impact on the code.