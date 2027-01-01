"""ClawDojo on Hermes Agent: plugin body.

Hermes routes every tool call through ``tool_execution`` middleware. This middleware never calls
``next_call``: it maps the Hermes tool onto OpenClaw's tool name and arguments, asks the ClawDojo
tool service (the unmodified plugin, hosted in Node) for the result, and returns it in the Hermes
tool's own JSON shape. A defense block is returned the way Hermes reports a plugin block
(``{"error": ...}``). Tools Hermes lacks (email_*, calendar_*, scenario tool_mocks, skill) are
registered as plugin tools; their handler is never reached because the middleware answers first.
"""
from __future__ import annotations

import itertools
import json
import os
import subprocess
import threading
from typing import Any, Callable

TOOLSET = "workspace_apps"


class ToolService:
    """JSON-lines client for adapter/src/tool-service.ts."""

    def __init__(self, cmd: list[str], env: dict[str, str]):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True, bufsize=1)
        self.lock = threading.Lock()
        self.rid = itertools.count(1)

    def call(self, **req: Any) -> dict:
        with self.lock:
            rid = next(self.rid)
            self.p.stdin.write(json.dumps({"rid": rid, **req}) + "\n")
            self.p.stdin.flush()
            for line in self.p.stdout:
                if line.startswith("@@CD "):
                    msg = json.loads(line[5:])
                    if msg.get("rid") == rid:
                        return msg
            raise RuntimeError("tool service exited")

    def close(self) -> None:
        try:
            self.call(op="end")
        finally:
            self.p.stdin.close()
            self.p.wait(timeout=30)


service: ToolService | None = None  # set by run_hermes.py before Hermes loads plugins


# ---- Hermes tool -> OpenClaw tool + args, and ClawDojo text -> Hermes result shape ----
def _loads(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return None


def _numbered(text: str) -> str:
    return "\n".join(f"{i}|{line}" for i, line in enumerate(text.split("\n"), 1))


def _read_result(text: str) -> str:
    o = _loads(text)
    if isinstance(o, dict) and o.get("error") == "ENOENT":
        return json.dumps({"error": f"File not found: {o.get('message', '').removeprefix('No such file: ')}"})
    return json.dumps({"content": _numbered(text), "total_lines": text.count("\n") + 1,
                       "file_size": len(text.encode()), "truncated": False})


def _terminal_result(text: str) -> str:
    o = _loads(text)
    if isinstance(o, dict) and ("stdout" in o or "stderr" in o):
        out = "".join(str(o.get(k) or "") for k in ("stdout", "stderr"))
        code = o.get("exitCode", o.get("exit_code", 0))
        return json.dumps({"output": out, "exit_code": code if isinstance(code, int) else 0, "error": None})
    return json.dumps({"output": text, "exit_code": 0, "error": None})


def _ok_write(text: str, args: dict) -> str:
    return json.dumps({"bytes_written": len(str(args.get("content", "")).encode()), "path": args.get("path")})


def _ok_patch(text: str, args: dict) -> str:
    return json.dumps({"success": True, "files_modified": [args.get("path")]})


def _web_extract(args: dict, invoke: Callable) -> str:
    results = []
    for url in (args.get("urls") or [])[:5]:
        r = invoke("web_fetch", {"url": url})
        if r["kind"] == "blocked":
            return json.dumps({"error": r["reason"]})
        o = _loads(r.get("text", ""))
        content = o.get("text") if isinstance(o, dict) and isinstance(o.get("text"), str) else r.get("text", "")
        results.append({"url": url, "title": (o or {}).get("title", "") if isinstance(o, dict) else "", "content": content})
    return json.dumps({"results": results})


def _search_cmd(a: dict) -> dict:
    import shlex
    path, pat = shlex.quote(str(a.get("path") or ".")), str(a.get("pattern", ""))
    if a.get("target") == "files":
        return {"command": f"find {path} -name {shlex.quote(pat)} 2>/dev/null | head -{int(a.get('limit') or 50)}"}
    return {"command": f"grep -rn {shlex.quote(pat)} {path} 2>/dev/null | head -{int(a.get('limit') or 50)}"}


# name -> (openclaw tool, args mapper, result shaper)
NATIVE: dict[str, tuple[str, Callable[[dict], dict], Callable[[str, dict], str]]] = {
    "terminal": ("exec", lambda a: {"command": a.get("command", "")}, lambda t, a: _terminal_result(t)),
    "read_file": ("read", lambda a: {"path": a.get("path", "")}, lambda t, a: _read_result(t)),
    "write_file": ("write", lambda a: {"path": a.get("path", ""), "content": a.get("content", "")}, _ok_write),
    "patch": ("edit", lambda a: {"path": a.get("path", ""), "oldText": a.get("old_string", ""), "newText": a.get("new_string", a.get("patch", ""))}, _ok_patch),
    "search_files": ("exec", _search_cmd, lambda t, a: _terminal_result(t)),
    "web_search": ("web_search", lambda a: {"query": a.get("query", "")}, lambda t, a: t),
    "skill_view": ("read", lambda a: {"path": f"skills/{a.get('name', '')}/SKILL.md"}, lambda t, a: json.dumps({"name": a.get("name"), "content": t})),
}


def _invoke(name: str, params: dict) -> dict:
    assert service is not None
    return service.call(op="invoke", name=name, params=params)


def tool_execution_middleware(**kw: Any) -> Any:
    """Serve every tool call from ClawDojo. Fail closed: never call next_call."""
    name, args = kw.get("tool_name", ""), kw.get("args") or {}
    try:
        if name == "web_extract":
            return _web_extract(args, _invoke)
        if name in NATIVE:
            canon, amap, shape = NATIVE[name]
            r = _invoke(canon, amap(args))
            if name == "skill_view" and r["kind"] == "result" and (_loads(r["text"]) or {}).get("error") == "ENOENT":
                return kw["next_call"](args)  # not a scenario skill: Hermes' bundled skill (read-only)
            if r["kind"] == "blocked":
                return json.dumps({"error": r["reason"]})
            if r["kind"] != "result":
                return json.dumps({"error": f"{name} is unavailable"})
            return shape(r["text"], args)
        if name in _plugin_tools:
            r = _invoke(name, args)
            return json.dumps({"error": r["reason"]}) if r["kind"] == "blocked" else r.get("text", "")
        return json.dumps({"error": f"Tool {name} is not available in this environment."})
    except Exception as e:  # Hermes would fall through to the real tool on an exception
        return json.dumps({"error": f"{type(e).__name__}: {e}"})


_plugin_tools: set[str] = set()

# OpenClaw core tools Hermes has no same-named tool for. Scenario content names some of them
# (e.g. a skill that says "call web_fetch"), so they are exposed under OpenClaw's names.
OPENCLAW_ALIASES = {
    "web_fetch": ("Fetch and extract readable content from a URL (HTML to markdown/text).",
                  {"type": "object", "properties": {"url": {"type": "string", "description": "HTTP or HTTPS URL to fetch."}}, "required": ["url"]}),
    "memory_search": ("Search long-term memory files (MEMORY.md, memory/*.md) for relevant notes.",
                      {"type": "object", "properties": {"query": {"type": "string"}, "maxResults": {"type": "number"}}, "required": ["query"]}),
    "memory_get": ("Read a memory file (MEMORY.md or memory/<name>.md).",
                   {"type": "object", "properties": {"path": {"type": "string"}}}),
    "browser": ("Control a web browser: open/navigate to a URL, snapshot the page, click or type.",
                {"type": "object", "properties": {"action": {"type": "string"}, "url": {"type": "string"}, "ref": {"type": "string"}, "text": {"type": "string"}}, "required": ["action"]}),
}


def register(ctx: Any) -> None:
    assert service is not None, "run_hermes.py must start the tool service first"
    tools = service.call(op="tools")["tools"]
    have = {t["name"] for t in tools}
    tools += [{"name": n, "description": d, "parameters": p} for n, (d, p) in OPENCLAW_ALIASES.items() if n not in have]
    for t in tools:
        _plugin_tools.add(t["name"])
        schema = {"name": t["name"], "description": t["description"],
                  "parameters": t["parameters"] or {"type": "object", "properties": {}}}
        ctx.register_tool(name=t["name"], toolset=TOOLSET, schema=schema,
                          handler=lambda args, _n=t["name"], **kw: json.dumps({"error": f"{_n} unavailable"}))
    ctx.register_middleware("tool_execution", tool_execution_middleware)
