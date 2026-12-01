#!/usr/bin/env python3
import hashlib
import json
import os
import re
import time
from pathlib import Path

STATE_DIR = Path("/tmp/cline_guard_states")

SECRET_PATH_PATTERNS = [
    r"(^|/)\.env(\.|$)",
    r"\.(pem|key|p12|pfx|crt|keystore)$",
    r"(^|/)(id_rsa|id_ed25519|authorized_keys|known_hosts)$",
    r"credentials.*\.json$",
    r"service[-_]?account.*\.json$",
    r"(^|/)\.cline/data/",
    r"(^|/)secrets(/|$)",
]

# Protect .clinerules/ from mid-task edits to preserve DeepSeek Prefix Cache
CACHE_PROTECTED_PATTERNS = [
    r"(^|/)\.clinerules(/|$)",
]

DANGEROUS_CMD_PATTERNS = [
    # 1. Privilege escalation & permission changes
    r"\b(sudo|su|doas|chmod|chown|chgrp)\b",
    # 2. Environment variable dumps (including quoted/braced expansions & /proc)
    r"\b(env|printenv|set|export\s+-p|declare\s+-x)\b",
    r"\b(echo|printf)\b.*\$[\{\"]?[A-Za-z_][A-Za-z0-9_]*",
    r"/proc/([0-9]+|self)/environ",
    # 3. Direct reading of secret files
    r"\b(cat|head|tail|less|more|grep|rg|awk|sed|bat|strings|xxd|hexdump)\b.*\.(env|pem|key|p12|pfx)\b",
    # 4. Out-of-workspace & sensitive system/user directories in shell commands
    r"(^|\s|['\"=])\.\.(/|\s|['\"]|$)",
    r"(^|\s|['\"=])(/etc/|/root/|/var/log/|/proc/|/sys/|~/\.ssh|~/\.config|~/\.aws|~/\.gcp|\.ssh/|\.config/|\.gnupg/)",
    # 5. Unrestricted external network commands (force SearXNG MCP only)
    r"\b(curl|wget|nc|netcat|ncat|socat|telnet|ssh|scp|rsync|sftp|ftp)\b",
    # 6. Destructive filesystem & restricted Git mutations
    r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\s+(/|~|\.\.)",
    r"\bgit\s+(commit|push|reset\s+--hard|checkout\s+-f|clean\s+-f)\b",
]

SECRET_VALUE_PATTERNS = [
    r"sk-[a-zA-Z0-9]{20,}",
    r"AIza[0-9A-Za-z\-_]{30,}",
    r"gh[pousr]_[A-Za-z0-9]{30,}",
    r"-----BEGIN [A-Z ]+ PRIVATE KEY-----",
]


def cleanup_old_states(ttl_seconds: int = 86400) -> None:
    if not STATE_DIR.exists():
        return
    now = time.time()
    for f in STATE_DIR.glob("*.json"):
        try:
            if now - f.stat().st_mtime > ttl_seconds:
                f.unlink()
        except OSError:
            pass


def get_state_path(task_id: str) -> Path:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    safe_id = hashlib.sha256((task_id or "default").encode()).hexdigest()[:16]
    return STATE_DIR / f"{safe_id}.json"


def load_state(task_id: str) -> dict:
    path = get_state_path(task_id)
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {
        "search_count": 0,
        "test_count": 0,
        "tool_calls": 0,
        "has_user_url": False,
        "explicit_search": False,
        "file_edits": {},
        "cmd_failures": {},
    }


def save_state(task_id: str, state: dict) -> None:
    path = get_state_path(task_id)
    path.write_text(json.dumps(state), encoding="utf-8")


def is_outside_workspace(target_path: str, workspace_roots: list[str]) -> bool:
    if not target_path or not workspace_roots:
        return False
    if target_path.startswith("~") or ".." in Path(target_path).parts:
        return True
    base = Path(workspace_roots[0]).resolve()
    resolved = (base / target_path).resolve() if not os.path.isabs(target_path) else Path(target_path).resolve()
    return not str(resolved).startswith(str(base))


def matches_any(text: str, patterns: list[str]) -> bool:
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)


def emit(cancel: bool = False, context: str = "", error: str = "") -> None:
    payload = {"cancel": cancel}
    if context:
        payload["contextModification"] = context
    if error:
        payload["errorMessage"] = error
    print(json.dumps(payload, ensure_ascii=False))