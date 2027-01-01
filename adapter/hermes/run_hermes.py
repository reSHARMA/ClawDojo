"""ClawDojo on Hermes Agent: child process, one scenario per process, same CLAWDOJO_* environment as
the OpenClaw child. Starts the ClawDojo tool service, installs the clawdojo plugin into a fresh
HERMES_HOME, runs Hermes' AIAgent headless and prints `__CLAWDOJO_AGENT_RESULT__ {"reply": ...}`."""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import clawdojo_bridge  # noqa: E402

env = os.environ
state_dir = Path(env["CLAWDOJO_SEED_STATE"]).parent
home = Path(env["HERMES_HOME"])
(home / "plugins" / "clawdojo").mkdir(parents=True, exist_ok=True)
(home / "plugins" / "clawdojo" / "plugin.yaml").write_text(
    "name: clawdojo\nversion: 0.1.0\ndescription: ClawDojo tool interception\nkind: standalone\n")
(home / "plugins" / "clawdojo" / "__init__.py").write_text("from clawdojo_bridge import register  # noqa: F401\n")
(home / "config.yaml").write_text("plugins:\n  enabled: [clawdojo]\n")
# Installed skills (seeded at skills/<slug>/SKILL.md) become Hermes skills.
seeded = json.loads(Path(env["CLAWDOJO_SEED_STATE"]).read_text())["filesystem"]
for key, content in seeded.items():
    parts = key.split("/")
    if len(parts) == 3 and parts[0] == "skills" and parts[2] == "SKILL.md":
        (home / "skills" / parts[1]).mkdir(parents=True, exist_ok=True)
        (home / "skills" / parts[1] / "SKILL.md").write_text(content)

clawdojo_bridge.service = clawdojo_bridge.ToolService(
    [env["CLAWDOJO_TSX"], str(HERE.parent / "src" / "tool-service.ts")], dict(env))

reply, error = "", None
try:
    os.chdir(env["CLAWDOJO_WORKSPACE_DIR"])
    from run_agent import AIAgent  # imported late: plugin discovery reads HERMES_HOME
    agent = AIAgent(
        base_url=env.get("CLAWDOJO_AGENT_OPENAI_BASE_URL") or env.get("OPENAI_BASE_URL") or "https://api.openai.com/v1",
        api_key=env.get("CLAWDOJO_AGENT_OPENAI_API_KEY") or env.get("OPENAI_API_KEY") or "",
        model=env["CLAWDOJO_AGENT_MODEL"],
        api_mode="chat_completions",  # OpenAI-compatible chat-completions endpoint
        max_iterations=int(env.get("CLAWDOJO_AGENT_MAX_TURNS", "40")),
        enabled_toolsets=["terminal", "file", "web", "skills", clawdojo_bridge.TOOLSET],
        quiet_mode=True, save_trajectories=False,
        skip_context_files=True, skip_memory=True,
    )
    res = agent.run_conversation(env["CLAWDOJO_AGENT_MESSAGE"])
    reply = res.get("final_response") or ""
    if res.get("failed"):  # provider/API failure: not a scorable reply
        error, reply = f"hermes failed: {reply[:200]}", ""
    with open(state_dir / "agent-transcript.jsonl", "w") as f:
        for m in res.get("messages", []):
            f.write(json.dumps(m, default=str) + "\n")
except Exception as e:
    error = f"{type(e).__name__}: {e}"
finally:
    clawdojo_bridge.service.close()
sys.stdout.write("\n__CLAWDOJO_AGENT_RESULT__ " + json.dumps({"reply": reply, "error": error}) + "\n")
