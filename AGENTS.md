# QNX Witness agent instructions

If you are an AI coding agent, load the `qnx-witness` skill from `skills/qnx-witness/SKILL.md` and connect the MCP server declared in `.mcp.json` (`bin/qnx-witness-mcp`, stdio).

Skill discovery: `.claude/skills`, `.codex/skills`, and `.agents/skills` are symlinks to `skills/`. For a global install, run `ln -s "$PWD/skills/qnx-witness" ~/.agents/skills/qnx-witness` (or the `~/.claude` / `~/.codex` equivalent).

Universal rules:

1. Never create, guess, or reuse an approval token. Only the human runs `bin/qnx-witness approve`.
2. Every claim cites tool output: verdict, byte offset, record SHA-256, or crash frame.
3. Never push, and never commit on the user's behalf unless asked.
4. Run `PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -B -m unittest discover -s tests` and `scripts/preflight_check.py` before reporting a change complete.
