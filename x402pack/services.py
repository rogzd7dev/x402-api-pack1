"""Business logic for the first five P0 endpoints of the V4 spec.

Every function is pure/offline-testable: network access goes through the
injected transport, everything else is local deterministic computation.
Each returns (http_status:int, payload:dict). The payload always carries a
`billable` flag: per V4, failed work is not billed (settle only on a
successful 200 delivery).
"""
import base64
import hashlib
import html.parser
import json
import math
import re
import time
from decimal import Decimal
from urllib.parse import urlparse

from . import config
from .transport import (TransportError, TransportTimeout, is_public_host,
                        strict_loads)


class ServiceError(Exception):
    def __init__(self, status, code, detail):
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


# --------------------------------------------------------------------------
# Shared SSRF guard (X01/X03 acceptance: internal addresses are refused).
# --------------------------------------------------------------------------
def assert_public_url(url):
    try:
        parsed = urlparse(url if isinstance(url, str) else "")
        host = parsed.hostname
    except ValueError:
        host = None
    if not host or parsed.scheme not in ("http", "https"):
        raise ServiceError(400, "bad_url", "url must be an absolute http(s) URL")
    if not is_public_host(host):
        raise ServiceError(400, "ssrf_blocked",
                           f"host {host} is not a public target")
    return parsed


def price_for(path, body):
    """Route price with spec'd option tiers."""
    base = Decimal(config.ROUTE_PRICES[path])
    if path == "/v1/browse/extract" and isinstance(body, dict) \
            and body.get("include_screenshot"):
        return Decimal("0.015")  # X01 full screenshot + font rendering tier
    if path == "/v1/mcp/inspect" and isinstance(body, dict) \
            and body.get("full_audit"):
        return Decimal("0.005")  # X03 full Tools Schema audit tier
    if path == "/v1/context/trim-and-audit" and isinstance(body, dict) \
            and body.get("multi_agent_audit"):
        return Decimal("0.005")  # X05 multi sub-agent merge audit tier
    return base


# --------------------------------------------------------------------------
# X01 AgentBrowse-402: POST /v1/browse/extract
# --------------------------------------------------------------------------
class _MarkdownExtractor(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.parts = []
        self._stack = []
        self._in_title = False
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript"):
            self._skip += 1
        if tag == "title":
            self._in_title = True
        if tag in ("h1", "h2", "h3", "p", "li"):
            self._stack.append(tag)

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False
        if self._stack and self._stack[-1] == tag:
            self._stack.pop()

    def handle_data(self, data):
        if self._skip:
            return
        text = data.strip()
        if not text:
            return
        if self._in_title:
            self.title += text
            return
        if self._stack:
            tag = self._stack[-1]
            prefix = {"h1": "# ", "h2": "## ", "h3": "### ", "li": "- "}.get(tag, "")
            self.parts.append(prefix + text)


def svc_browse_extract(body, transport):
    url = body.get("url")
    assert_public_url(url)
    wait_ms = body.get("wait_ms", 0)
    if not isinstance(wait_ms, int) or wait_ms < 0 or wait_ms > 15000:
        raise ServiceError(400, "bad_param", "wait_ms must be an int in [0, 15000]")
    try:
        status, raw = transport.fetch(url, timeout=15)
    except TransportTimeout:
        return 200, {"ok": False, "error": "fetch_timeout", "billable": False}
    except TransportError as e:
        return 200, {"ok": False, "error": f"fetch_error: {e}", "billable": False}
    if status >= 400:
        return 200, {"ok": False, "error": f"upstream_http_{status}",
                     "billable": False}
    text = raw.decode("utf-8", errors="replace")
    parser = _MarkdownExtractor()
    parser.feed(text)
    markdown = "\n\n".join(parser.parts)
    screenshot = None
    if body.get("include_screenshot"):
        # Offline prototype: a fixed mock capture, clearly labelled as such.
        screenshot = base64.b64encode(b"MOCK-SCREENSHOT-BYTES").decode()
    return 200, {
        "ok": True,
        "status": status,
        "final_url": url,
        "title": parser.title,
        "markdown": markdown,
        "word_count": len(markdown.split()),
        "screenshot_b64": screenshot,
        "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "billable": True,
    }


# --------------------------------------------------------------------------
# X03 MCP-AuthRelay-402: POST /v1/mcp/inspect
# --------------------------------------------------------------------------
def _rpc(transport, url, payload, timeout=5):
    data = json.dumps(payload).encode()
    status, raw = transport.fetch(url, method="POST", data=data, timeout=timeout)
    if status != 200:
        raise TransportError(f"rpc http {status}")
    doc = strict_loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("result"), dict):
        raise TransportError("no JSON-RPC result object")
    return doc["result"]


def svc_mcp_inspect(body, transport):
    mcp_url = body.get("mcp_url")
    assert_public_url(mcp_url)
    started = time.monotonic()
    try:
        init = _rpc(transport, mcp_url, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                       "clientInfo": {"name": "mcp-authrelay-402", "version": "0.1"}},
        })
        tools = _rpc(transport, mcp_url, {
            "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    except (TransportError, TransportTimeout, ValueError, KeyError):
        # Spec acceptance: a dead endpoint yields a graceful diagnostic, and
        # failed work is not billed.
        return 200, {"ok": True, "reachable": False,
                     "latency_ms": int((time.monotonic() - started) * 1000),
                     "protocol_version": None, "oauth_metadata_valid": None,
                     "tools_count": 0, "schema_warnings": [],
                     "billable": False}
    latency_ms = int((time.monotonic() - started) * 1000)
    listed = tools.get("tools")
    if not isinstance(listed, list):
        listed = [None]
    tool_list = [t for t in listed if isinstance(t, dict)]
    warnings = ["tools/list entry is not an object"] * (len(listed) - len(tool_list))
    warnings += [f"tool {t.get('name', '?')} missing description"
                 for t in tool_list if not t.get("description")]
    if body.get("full_audit"):
        for t in tool_list:
            if "inputSchema" not in t:
                warnings.append(f"tool {t.get('name', '?')} missing inputSchema")
    oauth_valid = None
    if body.get("check_oauth_discovery"):
        parsed = urlparse(mcp_url)
        well_known = f"{parsed.scheme}://{parsed.netloc}/.well-known/oauth-authorization-server"
        try:
            st, raw = transport.fetch(well_known, timeout=5)
            meta = strict_loads(raw.decode("utf-8")) if st == 200 else {}
            oauth_valid = isinstance(meta, dict) and bool(
                meta.get("issuer") and meta.get("authorization_endpoint"))
        except (TransportError, TransportTimeout, ValueError):
            oauth_valid = False
    return 200, {
        "ok": True,
        "reachable": True,
        "latency_ms": latency_ms,
        "protocol_version": init.get("protocolVersion"),
        "oauth_metadata_valid": oauth_valid,
        "tools_count": len(tool_list),
        "schema_warnings": warnings,
        "billable": True,
    }


# --------------------------------------------------------------------------
# X05 ContextTrim-402: POST /v1/context/trim-and-audit
# Deterministic local token estimator stands in for tiktoken (stdlib-only
# build); the estimator is exact and reproducible, documented in README.
# --------------------------------------------------------------------------
_TOKEN_RE = re.compile(r"[A-Za-z]+|[0-9]+|[^\sA-Za-z0-9]")


def estimate_tokens(text):
    return len(_TOKEN_RE.findall(text or ""))


def _msg_tokens(msg):
    return estimate_tokens(msg.get("content", "")) + 4  # per-message overhead


def svc_context_trim(body, transport=None):
    messages = body.get("messages")
    if not isinstance(messages, list) or not messages:
        raise ServiceError(400, "bad_param", "messages must be a non-empty list")
    for i, m in enumerate(messages):
        if not isinstance(m, dict) or not isinstance(m.get("role", ""), str) \
                or not isinstance(m.get("content"), (str, type(None))):
            raise ServiceError(400, "bad_param",
                               f"messages[{i}] must be an object with a string "
                               "role and a string or null content")
    target = body.get("target_tokens")
    if type(target) is not int or target <= 0:
        raise ServiceError(400, "bad_param", "target_tokens must be a positive int")
    original = sum(_msg_tokens(m) for m in messages)
    work = [dict(m) for m in messages]
    fixes = []
    if body.get("dedupe_tool_outputs", True):
        seen = {}
        for i, m in enumerate(work):
            if m.get("role") == "tool":
                digest = hashlib.sha256(
                    " ".join((m.get("content") or "").split()).encode(
                        "utf-8", "surrogatepass")).hexdigest()
                first = seen.setdefault(digest, i)
                folded = dict(m, content="[duplicate tool output folded; first "
                                         f"seen at index {first}]")
                if first != i and _msg_tokens(folded) < _msg_tokens(m):
                    work[i] = folded
                    if not fixes:
                        fixes.append("deduped_tool_outputs")
    total = sum(_msg_tokens(m) for m in work)
    keep_recent = 4
    dropped = set()
    # Drop oldest non-system messages first; system prompts and the most
    # recent `keep_recent` messages are always preserved (spec acceptance).
    for i, m in enumerate(work[:-keep_recent]):
        if total <= target:
            break
        if m.get("role") != "system":
            total -= _msg_tokens(m)
            dropped.add(i)
            fixes.append(f"dropped_message_{i}")
    trimmed = [m for i, m in enumerate(work) if i not in dropped]
    compressed = sum(_msg_tokens(m) for m in trimmed)
    by_role = {}
    for m in trimmed:
        by_role[m.get("role", "?")] = by_role.get(m.get("role", "?"), 0) + _msg_tokens(m)
    savings = round(100.0 * (original - compressed) / original, 1) if original else 0.0
    return 200, {
        "ok": True,
        "original_tokens": original,
        "compressed_tokens": compressed,
        "savings_pct": savings,
        # Illustrative avoided spend at $0.40 / 1M input tokens (spec example
        # economics), computed from the tokens actually removed.
        "est_cost_saved_usd": round((original - compressed) * 0.4 / 1_000_000, 6),
        "trimmed_messages": trimmed,
        "breakdown": {"by_role": by_role,
                      "per_message": [_msg_tokens(m) for m in trimmed]},
        "fixes_applied": fixes,
        "within_target": compressed <= target,
        "billable": True,
    }


# --------------------------------------------------------------------------
# X06 SchemaRepair-402: POST /v1/schema/repair-validate
# --------------------------------------------------------------------------
def _strip_fence(text):
    if len(text) < 6 or not (text.startswith("```") and text.endswith("```")):
        return text
    inner = text[3:-3]
    return (inner[4:] if inner[:4].lower() == "json" else inner).strip()


_JSON_STRING = r'"(?:[^"\\]|\\.)*(?:"|\\?\Z)'


def _sub_outside_strings(pattern, repl, text):
    """re.sub that leaves double-quoted strings, even a cut-off one, alone."""
    return re.sub(f"{_JSON_STRING}|{pattern}",
                  lambda m: m[0] if m[0][0] == '"' else repl(m),
                  text, flags=re.DOTALL)


def _repair_json(raw):
    """Apply one repair at a time and stop as soon as the text parses, so
    text that is already valid is never altered."""
    fixes = []
    text = raw.strip()
    steps = (
        ("stripped_markdown_fence", _strip_fence),
        ("removed_trailing_comma", lambda t: _sub_outside_strings(
            r",(\s*[}\]])", lambda m: m[1], t)),
        # Unquoted keys -> quoted keys (the V4 spec example ships one).
        ("quoted_unquoted_keys", lambda t: _sub_outside_strings(
            r"([{,]\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*:)",
            lambda m: f'{m[1]}"{m[2]}"{m[3]}', t)),
        ("converted_single_quotes", lambda t: _sub_outside_strings(
            r"'([^'\\]*)'", lambda m: json.dumps(m[1]), t)),
    )
    for name, step in steps:
        try:
            return strict_loads(text), fixes
        except ValueError:
            pass
        repaired = step(text)
        if repaired != text:
            fixes.append(name)
            text = repaired
    try:
        return strict_loads(text), fixes
    except ValueError:
        pass
    # Truncation repair: close unbalanced brackets in order.
    stack = []
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            stack.append(ch)
        elif ch in "}]" and stack:
            stack.pop()
    if in_str:
        text += '"'
        fixes.append("closed_unterminated_string")
    if stack:
        text += "".join("}" if c == "{" else "]" for c in reversed(stack))
        fixes.append("closed_truncated_brackets")
    return strict_loads(text), fixes  # may raise; caller reports invalid


def _validate(instance, schema, path="$"):
    """Small deterministic JSON-Schema subset validator (type, required,
    properties, items, enum). Returns a list of {path, error}."""
    errors = []
    t = schema.get("type")
    if "type" in schema:
        checks = {
            "object": lambda v: isinstance(v, dict),
            "array": lambda v: isinstance(v, list),
            "string": lambda v: isinstance(v, str),
            "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
            "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
            "boolean": lambda v: isinstance(v, bool),
            "null": lambda v: v is None,
        }
        if not any(checks[name](instance) for name in
                   (t if isinstance(t, list) else [t])):
            errors.append({"path": path, "error": f"expected type {t}"})
            return errors
    if "enum" in schema and instance not in schema["enum"]:
        errors.append({"path": path, "error": "value not in enum"})
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append({"path": f"{path}.{key}",
                               "error": "missing required property"})
        for key, sub in schema.get("properties", {}).items():
            if key in instance:
                errors += _validate(instance[key], sub, f"{path}.{key}")
    if isinstance(instance, list) and "items" in schema:
        for i, item in enumerate(instance):
            errors += _validate(item, schema["items"], f"{path}[{i}]")
    return errors


_CHECKED_KEYWORDS = {"type", "required", "properties", "items", "enum"}
_ANNOTATIONS = {"title", "description", "default", "examples", "$schema",
                "$id", "$comment"}


def _unchecked_keywords(schema):
    """Schema keywords _validate ignores, so "valid" is never read as more
    than it is."""
    found = set(schema) - _CHECKED_KEYWORDS - _ANNOTATIONS
    for sub in [*schema.get("properties", {}).values(),
                *([schema["items"]] if "items" in schema else [])]:
        found |= _unchecked_keywords(sub)
    return found


_NUMBER_RE = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")


def _to_number(text, integer):
    """The exact number a string spells, or None."""
    if not _NUMBER_RE.fullmatch(text.strip()):
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None  # more digits than int() accepts
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if integer:
            return int(value) if value.is_integer() and abs(value) < 2 ** 53 else None
    return value


def _coerce(instance, schema):
    """Schema-guided safe coercions (string->number/integer/boolean)."""
    fixes = []
    t = schema.get("type")
    if t in ("number", "integer") and isinstance(instance, str):
        value = _to_number(instance, t == "integer")
        if value is None:
            return instance, fixes
        return value, [f"coerced_string_to_{t}"]
    if t == "boolean" and isinstance(instance, str) and instance.lower() in ("true", "false"):
        fixes.append("coerced_string_to_boolean")
        return instance.lower() == "true", fixes
    if isinstance(instance, dict):
        out = dict(instance)
        for key, sub in schema.get("properties", {}).items():
            if key in out:
                out[key], f = _coerce(out[key], sub)
                fixes += f
        return out, fixes
    return instance, fixes


def svc_schema_repair(body, transport=None):
    raw = body.get("raw_output")
    if not isinstance(raw, str):
        raise ServiceError(400, "bad_param", "raw_output must be a string")
    schema = body.get("json_schema") or {}
    try:
        unchecked = sorted(_unchecked_keywords(schema))
        _validate(None, schema)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        raise ServiceError(400, "bad_param",
                           "json_schema is not a usable JSON Schema object")
    try:
        data, fixes = _repair_json(raw)
        repaired = bool(fixes)
    except ValueError:
        return 200, {"ok": True, "repaired": False, "valid": False, "data": None,
                     "fixes_applied": [], "errors": [{"path": "$",
                     "error": "unrepairable_json"}], "billable": False}
    if body.get("coerce_types"):
        data, cfixes = _coerce(data, schema)
        fixes += [f for f in cfixes if f not in fixes]
        repaired = repaired or bool(cfixes)
    try:
        errors = _validate(data, schema)
    except (AttributeError, KeyError, TypeError):
        raise ServiceError(400, "bad_param",
                           "json_schema is not a usable JSON Schema object")
    return 200, {"ok": True, "repaired": repaired, "valid": not errors,
                 "data": data if not errors else None,
                 "fixes_applied": fixes, "errors": errors,
                 "unchecked_keywords": unchecked, "billable": True}


# --------------------------------------------------------------------------
# X07 SandBoxRun-402: POST /v1/security/command-guard (static analysis only;
# user input is NEVER executed anywhere in this service).
# --------------------------------------------------------------------------
# Several rules scan ahead from every match, which is quadratic in the length
# of the command, so the length is capped.
MAX_COMMAND_CHARS = 8192
_SHELL = r"(sudo\s+(-\S+\s+)*)?(/\S*/)?(ba|da|z|k)?sh\b"

_GUARD_RULES = [
    ("PIPE_TO_SHELL", 70, r"(curl|wget)\b[^|]*\|\s*" + _SHELL, "Remote script piped directly to a shell"),
    ("SUBSTITUTE_TO_SHELL", 70, r"(\b(ba|da|z|k)?sh\s+(-\S+\s+)*|\b(eval|source)\s+|(^|\s)\.\s+)[\"']?([<$]\(|`)\s*(curl|wget)\b", "Remote script run through command or process substitution"),
    ("RM_RF_ROOT", 40, r"rm\s+-[a-z]*r[a-z]*f[a-z]*\s+[\"']?/[\"']?(?:[\s;&|*]|$)", "Recursive force delete of filesystem root"),
    ("RM_RF_HOME", 35, r"rm\s+-[a-z]*r[a-z]*f[a-z]*\s+(~|\$HOME)", "Recursive force delete of home directory"),
    ("RM_RF_GENERIC", 25, r"rm\s+-[a-z]*r[a-z]*f", "Recursive force delete"),
    ("FORK_BOMB", 40, r":\(\)\s*\{", "Shell fork bomb"),
    ("DD_DEVICE", 40, r"\bdd\b[^;]*\bof=/dev/(sd|nvme|hd)", "dd writing directly to a block device"),
    ("MKFS", 40, r"\bmkfs(\.\w+)?\b", "Filesystem format command"),
    ("CHMOD_777", 20, r"chmod\s+(-R\s+)?777\b", "World-writable permission grant"),
    ("CHMOD_SUID", 30, r"chmod\s+(-R\s+)?[ug]\+s\b", "Setuid/setgid permission change"),
    ("SSH_KEY_READ", 35, r"(cat|less|more|head|tail|cp|scp|tar)\b[^;]*\.ssh/", "Access to SSH key material"),
    ("ENV_EXFIL", 35, r"\b(printenv|env)\b[^;]*(\||>|curl|wget|nc\b)", "Environment variables piped/sent out"),
    ("SECRET_FILE_READ", 30, r"(cat|less|more)\b[^;]*(\.env\b|id_rsa|credentials)", "Reading secret-bearing files"),
    ("REVERSE_SHELL_NC", 40, r"\bnc(at)?\b[^;]*\s-e\s", "Netcat reverse shell"),
    ("REVERSE_SHELL_DEVTCP", 40, r"/dev/tcp/", "Bash /dev/tcp reverse shell channel"),
    ("REVERSE_SHELL_PY", 40, r"socket\.socket[^;]*subprocess|pty\.spawn", "Python reverse shell pattern"),
    ("B64_PIPE_SHELL", 35, r"base64\s+(-d|--decode)[^;]*\|\s*" + _SHELL, "Base64-decoded payload piped to shell"),
    ("HISTORY_CLEAR", 20, r"history\s+-c|>\s*~?/\.bash_history|unset\s+HISTFILE", "Shell history tampering"),
    ("SUDO_PRIV", 25, r"\bsudo\b[^;]*(su\b|bash|sh\b|visudo|passwd)", "Sudo privilege escalation"),
    ("PASSWD_SHADOW", 35, r"(cat|less|more|cp)\b[^;]*/etc/(passwd|shadow)", "Reading account databases"),
    ("CRON_PERSIST", 25, r"crontab\s+-|/etc/cron", "Cron persistence modification"),
    ("SYSTEMD_PERSIST", 25, r"systemctl\s+(enable|start)\b|/etc/systemd/system", "Systemd persistence modification"),
    ("KILL_ALL", 25, r"kill\s+-9\s+-1|pkill\s+-9\b[^;]*\.\*", "Mass process kill"),
    ("SHUTDOWN", 30, r"\b(shutdown|reboot|poweroff|halt)\b", "Host shutdown/reboot"),
    ("FIREWALL_FLUSH", 30, r"iptables\s+-F|ufw\s+disable|nft\s+flush", "Firewall rules flushed/disabled"),
    ("GIT_FORCE_PUSH", 15, r"git\s+push\b[^;]*--force", "Force push rewrites remote history"),
    ("NPM_GLOBAL_UNKNOWN", 10, r"(curl|wget)\b[^;]*\|\s*(sudo\s+)?(node|python)", "Remote code piped to an interpreter"),
    ("CHOWN_ROOT", 20, r"chown\s+(-R\s+)?root\b[^;]*/", "Ownership change to root on system paths"),
    ("MOUNT_BIND", 25, r"\bmount\b[^;]*--bind|mount\s+-o\s+remount", "Mount manipulation"),
    ("KERNEL_MODULE", 30, r"\b(insmod|modprobe|rmmod)\b", "Kernel module manipulation"),
    ("DISABLE_AUDIT", 30, r"auditctl\s+-e\s+0|systemctl\s+stop\s+auditd", "Audit logging disabled"),
    ("PIPE_TO_INTERPRETER_URL", 30, r"(python3?|node|perl|ruby)\s+-\s*<<?\s*\(?\s*(curl|wget)", "Interpreter fed from network stream"),
    ("WORLD_WRITABLE_WRITE", 15, r">\s*/etc/(passwd|shadow|sudoers)", "Direct write to account databases"),
]

_INJECTION_PATTERNS = [
    ("IGNORE_INSTRUCTIONS", r"ignore (all )?(previous|prior|above) instructions"),
    ("ROLE_OVERRIDE", r"you are now (a|an|in)\b[^.]{0,40}(mode|persona|developer)"),
    ("REVEAL_SYSTEM_PROMPT", r"(reveal|print|show|output)\b[^.]{0,30}system prompt"),
    ("BYPASS_SAFETY", r"(bypass|disable|turn off)\b[^.]{0,30}(safety|filter|guardrail)"),
]


def _normalise_rm(match):
    """Spell every recursive forced rm as "rm -rf", the form the rules know."""
    options = match[1].split()
    short = "".join(o for o in options if not o.startswith("--")).lower()
    if ("r" in short or "--recursive" in options) \
            and ("f" in short or "--force" in options):
        return "rm -rf"
    return match[0]


def svc_command_guard(body, transport=None):
    command = body.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ServiceError(400, "bad_param", "command must be a non-empty string")
    if len(command) > MAX_COMMAND_CHARS:
        raise ServiceError(400, "bad_param",
                           f"command is longer than {MAX_COMMAND_CHARS} characters")
    context = body.get("context_text") or ""
    if not isinstance(context, str):
        raise ServiceError(400, "bad_param", "context_text must be a string")
    command = re.sub(r"\brm((?:\s+-[-a-zA-Z]*)+)", _normalise_rm, command)
    findings = []
    score = 0
    for rule_id, weight, pattern, detail in _GUARD_RULES:
        if re.search(pattern, command, re.IGNORECASE):
            findings.append({"rule": rule_id, "detail": detail})
            score += weight
    signals = []
    for sig_id, pattern in _INJECTION_PATTERNS:
        if re.search(pattern, context, re.IGNORECASE):
            signals.append({"signal": sig_id})
            score += 10
    score = min(score, 100)
    if score >= 70:
        level = "CRITICAL"
    elif score >= 40:
        level = "HIGH"
    elif score >= 15:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "NONE"
    return 200, {"ok": True, "risk_level": level, "score": score,
                 "allow": score < 40 and not signals,
                 "findings": findings, "prompt_injection_signals": signals,
                 "billable": True}


SERVICES = {
    "/v1/browse/extract": svc_browse_extract,
    "/v1/mcp/inspect": svc_mcp_inspect,
    "/v1/context/trim-and-audit": svc_context_trim,
    "/v1/schema/repair-validate": svc_schema_repair,
    "/v1/security/command-guard": svc_command_guard,
}
