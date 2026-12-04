# AI agents

ApkSpy gives agents (Claude Code, Codex, any MCP client) its whole toolset as a **Python API**. An agent
writes a short program that calls ApkSpy, loops and filters, and prints only the answer, instead of making one
JSON tool call per step and reading every raw result. This is the "code mode" pattern: fewer round trips, and
large listings never enter the agent's context.

```python
# One run: every caller of Cipher.getInstance and the transformation each one asks for.
r = apkspy.xrefs(kind="method", target="Ljavax/crypto/Cipher;->getInstance", substring=True)
for x in r["xrefs"]:
    code = apkspy.decompile_method(method=x["from"])["methods"][0]["code"]
    modes = [l.strip() for l in code.splitlines() if "Cipher.getInstance(" in l]
    print(x["from"], modes)
```

Every MCP tool is a function of the `apkspy` module (see [Scripting](scripting.md)); its arguments are the
tool's, results are dicts. `apkspy.help("native xref")` prints typed signatures, and `apkspy.shape(result)`
prints a result's layout without its bulk.

## From a shell agent: `ApkSpy --exec`

```bash
# Against the ApkSpy window you have open: nothing is loaded again.
ApkSpy --exec - <<'EOF'
print(apkspy.list_apks())
EOF

# Without a window: open the APK first (bytecode analysis starts by itself; add --decompile for jadx).
ApkSpy --exec script.py --apk app.apk

# Keep a project open for many --exec calls.
ApkSpy --serve --project app.apkspy
```

With `-` the script comes from stdin and `import apkspy` is added. The window allows `--exec` while
**Settings > AI (MCP) > Let ApkSpy --exec use this window** is on (the default): it publishes a private
endpoint and a token in `agent-session.json` in the ApkSpy config folder, readable by your user only.

`ApkSpy --api [words]` prints the typed signatures of the matching functions, without starting anything.

## Through MCP: `api_search` and `run_python`

Two tools carry the same API over MCP:

- **`api_search`** returns the typed Python signatures of the functions that match a query.
- **`run_python`** runs agent-written Python with `apkspy` imported, against the open project, and returns what
  it prints (killed after `timeout_seconds`, output cut at `max_output_chars`).

**Code mode** shows a client only those (and `list_apks`) instead of every tool's schema: about 2.6 KB to
load instead of about 54 KB. Every tool stays callable from Python. Turn it on with **Code mode** under
Settings > AI (MCP), or `ApkSpy --mcp --code-mode` for the headless server.

## A Claude Code skill: `ApkSpy --install-skill`

`ApkSpy --install-skill` writes a skill to `~/.claude/skills/apkspy` (or the folder given): `SKILL.md` with how
to run code, how to find functions and how to work (what reads, what changes the project, what touches a
device), and `reference/apkspy.pyi`, the typed API generated from ApkSpy's tools. Run it again after updating
ApkSpy to refresh the reference.

## Safety

Scripts run as local processes with your rights, with the Python set under Settings > Scripts. The endpoint
listens on 127.0.0.1 only and needs its token. Renames and comments an agent makes are saved with the project
like yours; device, debugger and traffic functions act on a real phone.
