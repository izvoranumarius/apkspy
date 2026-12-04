#include "app/HeadlessMcp.hpp"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <mutex>
#include <thread>
#include "core/Bundle.hpp"
#include "core/Paths.hpp"
#include "core/Process.hpp"
#include "core/Project.hpp"
#include "core/ScriptRunner.hpp"
#include "core/Settings.hpp"
#include "core/Workspace.hpp"
#include "debug/DeviceService.hpp"
#include "mcp/AgentApi.hpp"
#include "mcp/McpHost.hpp"
#include "mcp/McpTransports.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#include "core/UniqueHandle.hpp"
#else
#include <csignal>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace {

// GUI-subsystem executable on Windows: stdout / stderr are written to the inherited handles directly.
void write(bool toErr, const std::string& text) {
#ifdef _WIN32
    DWORD wrote = 0;
    HANDLE h = GetStdHandle(toErr ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &wrote, nullptr);
#else
    std::fwrite(text.data(), 1, text.size(), toErr ? stderr : stdout);
    std::fflush(toErr ? stderr : stdout);
#endif
}
void err(const std::string& line) { write(true, line + "\n"); }
void out(const std::string& line) { write(false, line + "\n"); }

const char* kUsage =
    "Usage:\n"
    "  ApkSpy --mcp [--code-mode] [--project <file.apkspy>] [--apk <file>]... [options]\n"
    "      MCP server on stdin/stdout. --code-mode lists only api_search and run_python (agents write Python).\n"
    "  ApkSpy --exec <script.py | -> [--project <file.apkspy>] [--apk <file>]... [--decompile] [options]\n"
    "      Runs a Python script with the apkspy API and prints its output. Without --project / --apk it runs\n"
    "      against the ApkSpy window (or --serve) that is open, if one allows it; otherwise it opens the APKs itself.\n"
    "  ApkSpy --serve [--project <file.apkspy>] [--apk <file>]... [options]\n"
    "      Keeps the project open without a window, for --exec calls (Ctrl+C stops it).\n"
    "  ApkSpy --api [query]\n"
    "      Prints the typed signatures of the apkspy functions that match the query.\n"
    "  ApkSpy --install-skill [dir]\n"
    "      Writes a Claude Code skill for ApkSpy (default ~/.claude/skills/apkspy).\n"
    "Options: --jadx <path>, --adb <path>, --no-decompile, --no-devices, --analyze.";

std::atomic<bool> g_stop{false};

#ifdef _WIN32
BOOL WINAPI onConsoleCtrl(DWORD) {
    g_stop = true;
    return TRUE;
}
#else
void onSignal(int) { g_stop = true; }
#endif

bool processAlive(long long pid) {
    if (pid <= 0) return false;
#ifdef _WIN32
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
    if (!h) return false;
    const bool alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
    CloseHandle(h);
    return alive;
#else
    return kill(static_cast<pid_t>(pid), 0) == 0;
#endif
}

struct Options {
    std::string mode;  // mcp, exec, serve, api, install-skill
    std::string projectPath, jadx, adbPath, script, query, skillDir;
    std::vector<std::string> apks;
    bool decompile = true, decompileSet = false, withDevices = true, analyze = false, codeMode = false;
};

// The project / APKs opened headless, with the same Workspace the GUI uses.
struct Session {
    Settings settings;
    Workspace workspace;
    std::unique_ptr<DeviceService> devices;
    Project project;
    uint64_t loadedNotes = 0;

    bool open(const Options& o) {
        settings.load(pathutil::configFile("apkspy.settings"));
        workspace.setJadxPath(o.jadx.empty() ? settings.getString(Settings::kJadxPath, "jadx") : o.jadx);
        workspace.setJadxArgs(settings.getString(Settings::kJadxArgs, ""));
        if (!o.decompile) workspace.setJadxPath("");  // an empty path makes every jadx start fail fast
        if (o.withDevices) {
            devices = std::make_unique<DeviceService>();
            devices->setAdbPath(o.adbPath.empty() ? settings.getString(Settings::kAdbPath, "adb") : o.adbPath);
        }
        if (!o.projectPath.empty()) {
            if (!project.load(o.projectPath)) {
                err("not a valid ApkSpy project: " + o.projectPath);
                return false;
            }
            for (const ProjectApk& apk : project.apks()) {
                std::error_code ec;
                std::string path = apk.path;
                if (!fs::exists(pathutil::fromUtf8(path), ec) && !apk.bundle.empty()) {  // made from a bundle: make it again
                    const std::string name = pathutil::toUtf8(fs::path(pathutil::fromUtf8(path)).filename());
                    for (const auto& e : bundle::extract(apk.bundle, Workspace::jadxCacheRoot() + "/bundles").apks)
                        if (pathutil::toUtf8(fs::path(pathutil::fromUtf8(e.path)).filename()) == name) path = e.path;
                }
                if (!fs::exists(pathutil::fromUtf8(path), ec)) {
                    err("missing APK: " + apk.path);
                    continue;
                }
                workspace.addApk(path, apk.group);
            }
            workspace.annotations().replaceAll(project.annotations());
        } else {
            project.reset();
        }
        loadedNotes = workspace.annotations().version();
        for (const std::string& given : o.apks) {
            // A bundle (.apkm / .xapk / .apks / .aab) becomes APKs as in the window: the base with its splits merged.
            std::vector<std::string> paths = {given};
            std::string source;
            if (bundle::isBundle(given)) {
                const bundle::Result r = bundle::extract(given, Workspace::jadxCacheRoot() + "/bundles");
                if (!r.ok()) {
                    err("cannot open bundle " + given + ": " + r.error);
                    continue;
                }
                paths.clear();
                for (const auto& e : r.apks) paths.push_back(e.path);
                source = pathutil::normalize(given);
                err("bundle " + given + ": " + (r.merged ? std::to_string(r.merged) + " split(s) merged" : std::to_string(r.apks.size()) + " APK(s)") +
                    (r.summary.empty() ? std::string() : " - " + r.summary));
            }
            for (const std::string& path : paths) {
                const std::string group = project.uniqueGroupName(pathutil::toUtf8(fs::path(pathutil::fromUtf8(path)).stem()));
                if (workspace.addApk(path, group)) project.addApk(pathutil::normalize(path), group, source);
            }
        }
        if (o.analyze)
            for (Root const* r : workspace.apkRoots()) workspace.startAnalysis(r->title);
        return true;
    }

    // Notes an agent added are kept in the project file (only the notes: the rest of the file is not touched).
    void close() {
        workspace.cancelDecompile();
        if (workspace.annotations().version() != loadedNotes) {
            Project onDisk;
            if (project.hasPath() && onDisk.load(project.path())) {
                onDisk.setAnnotations(workspace.annotations().all());
                if (!onDisk.save(project.path())) err("could not save annotations to " + project.path());
            } else {
                err("annotations were not saved: no project file was given");
            }
        }
        workspace.closeAll();
    }
};

std::string pythonOf(const Settings& s) { return s.getString(Settings::kPythonPath, "python"); }

// The script to run: a file, or stdin ("-") saved to a file next to the API.
bool scriptFile(const std::string& arg, const fs::path& dir, std::string& path) {
    if (arg != "-") {
        path = arg;
        return true;
    }
    std::string code((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    const fs::path p = dir / "stdin_script.py";
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << code;
    path = pathutil::toUtf8(p);
    return static_cast<bool>(f);
}

// Runs the script and forwards its output line by line; `pump` is called while it runs (the owner loop of a
// headless session, so the script's calls are answered). Returns the script's exit code.
int runScript(const std::string& python, const std::string& supportDir, const std::string& script, const std::function<void()>& pump) {
    ChildProcess child = ChildProcess::spawn(scripting::command(python, supportDir, script));
    if (!child.valid()) {
        err("could not start Python (" + python + "): set its path in ApkSpy under Settings > Scripts");
        return 127;
    }
    std::atomic<bool> done{false};
    std::atomic<int> code{0};
    std::mutex m;
    std::vector<std::string> lines;
    std::thread reader([&] {
        child.readAll([&](std::string line) {
            std::lock_guard<std::mutex> lock(m);
            lines.push_back(std::move(line));
        });
        code = child.waitForExit();
        done = true;
    });
    const auto flush = [&] {
        std::vector<std::string> batch;
        {
            std::lock_guard<std::mutex> lock(m);
            batch.swap(lines);
        }
        for (const std::string& l : batch) out(l);
    };
    while (!done.load()) {
        if (g_stop.load()) child.killProcess();
        if (pump) pump();
        flush();
        std::this_thread::sleep_for(std::chrono::milliseconds(pump ? 1 : 20));
    }
    reader.join();
    flush();
    return code.load();
}

std::string homeDir() {
#ifdef _WIN32
    if (const char* p = std::getenv("USERPROFILE"); p && *p) return p;
#endif
    if (const char* h = std::getenv("HOME"); h && *h) return h;
    return ".";
}

// The tools, for --api and --install-skill: a host over an empty workspace lists them all.
std::vector<McpTool> allTools() {
    Workspace ws;
    DeviceService devices;  // its tools too (nothing starts until a tool is called)
    McpHost host(ws, &devices, false);
    std::vector<McpTool> tools = host.server().tools();
    host.shutdown();
    return tools;
}

const char* kSkill = R"MD(---
name: apkspy
description: Reverse engineer Android apps (APK, XAPK, APKM, AAB) with ApkSpy - manifest, decompiled Java and smali, bytecode cross-references, native libraries (ARM/x86 disassembly and C), strings and endpoints, security findings, string decoders, a live device and debugger. Use when asked to analyse, audit, triage or explain an Android app or one of its classes, methods or native functions.
---

# ApkSpy for agents

ApkSpy exposes every one of its tools as a function of the Python module `apkspy`. Write a short Python
program that calls them, loops and filters, and prints only what you need, then run it with ApkSpy. One run
replaces dozens of single tool calls and keeps raw listings out of your context.

## Running code

```bash
# Against the ApkSpy window the user has open (or an `ApkSpy --serve`): nothing to load.
"APKSPY_EXE" --exec - <<'EOF'
for a in apkspy.list_apks()["apks"]:
    print(a)
EOF

# Without a window: open the APK(s) first (analysis starts by itself; --decompile also runs jadx).
"APKSPY_EXE" --exec script.py --apk app.apk
"APKSPY_EXE" --serve --apk app.apk &   # keep it open across many --exec calls
```

`import apkspy` is done for you with `-`; in a file, import it yourself. Results are dicts; a failing call
raises `apkspy.ApkSpyError` with the reason. Through MCP the same thing is the `run_python` tool.

Results are often large. Look at a result's layout before printing from it:

```python
r = apkspy.xrefs(kind="method", target="Ljavax/crypto/Cipher;->getInstance", substring=True)
print(apkspy.shape(r))          # count: int 7 / xrefs: list of 7 / [0]: dict ... from, pc, target, line
for x in r["xrefs"]:
    print(x["from"])
```

## Finding functions

Do not guess names or arguments. Look them up:

```bash
"APKSPY_EXE" --api "native xref"     # typed signatures of the matching functions
```

or `apkspy.help("decompile")` inside a script, or the `api_search` MCP tool. The full typed API is in
[reference/apkspy.pyi](reference/apkspy.pyi): search it rather than reading it whole.

## How to work

- Start broad and cheap: `apk_info`, `audit_manifest`, `security_scan` summaries, `list_native_libs`. Print counts
  and the first few items, not whole listings.
- Analysis tools (classes, xrefs, call graphs, `decompile_method`) work on the bytecode; `--exec` with `--apk` starts
  that analysis by itself. `search_code`, `decompile_class` and `read_file` on Java sources need jadx's output: run
  with `--decompile` (slower), or against a window that has decompiled. `decompile_method` (ApkSpy's own
  decompiler) and `search_strings` / `xrefs` need no jadx.
- Page long results with the `limit` / `offset` arguments the functions take.
- Changes are visible to the user and saved with their project: `rename_symbol`, `rename_variable`,
  `add_annotation`. Rename only what you are sure of, and say what you changed. Everything else only reads.
- Device, debugger and traffic functions act on a real phone: ask before using them.
- Show the user code with `show_method` / `show_native` / `open_in_editor` when they are looking at the window.
)MD";

int installSkill(const Options& o) {
    const fs::path dir = o.skillDir.empty() ? fs::path(pathutil::fromUtf8(homeDir())) / ".claude" / "skills" / "apkspy" : pathutil::fromUtf8(o.skillDir);
    std::error_code ec;
    fs::create_directories(dir / "reference", ec);
    std::string exe = pathutil::exeDir();
#ifdef _WIN32
    exe += "\\ApkSpy.exe";
#else
    exe += "/apkspy";
#endif
    std::string skill = kSkill;
    for (size_t at = skill.find("APKSPY_EXE"); at != std::string::npos; at = skill.find("APKSPY_EXE", at + exe.size())) skill.replace(at, 10, exe);
    std::ofstream(dir / "SKILL.md", std::ios::binary | std::ios::trunc) << skill;
    std::ofstream(dir / "reference" / "apkspy.pyi", std::ios::binary | std::ios::trunc) << agentapi::moduleStub(allTools());
    if (!fs::exists(dir / "SKILL.md", ec)) {
        err("could not write the skill into " + pathutil::toUtf8(dir));
        return 1;
    }
    out("Skill written to " + pathutil::toUtf8(dir) + " (SKILL.md, reference/apkspy.pyi).");
    out("Claude Code finds it in new sessions; for a project only, pass that project's .claude/skills/apkspy.");
    return 0;
}

int printApi(const Options& o) {
    size_t total = 0;
    const std::vector<McpTool> tools = allTools();
    const std::string text = agentapi::reference(tools, o.query, 200, !o.query.empty(), &total);
    out(text);
    out("# " + std::to_string(total) + " of " + std::to_string(tools.size()) + " functions" + (o.query.empty() ? "" : " match \"" + o.query + "\""));
    return 0;
}

// --exec without --apk / --project: runs against an ApkSpy that published its session.
bool attachAndRun(const Options& o, int& code) {
    agentapi::Session s;
    if (!agentapi::readSession(s) || !processAlive(s.pid)) return false;
    const fs::path dir = pathutil::configDir() / ("agent-exec-" + std::to_string(
#ifdef _WIN32
                                                                       GetCurrentProcessId()
#else
                                                                       getpid()
#endif
                                                                           ));
    std::error_code ec;
    fs::create_directories(dir, ec);
    std::string error, script;
    if (!scripting::writeSupport(pathutil::toUtf8(dir), s.url, s.token, error) || !scriptFile(o.script, dir, script)) {
        err(error.empty() ? "cannot prepare the script" : error);
        code = 1;
        fs::remove_all(dir, ec);
        return true;
    }
    if (o.script == "-") {  // stdin scripts get the import, like run_python
        std::ifstream in(pathutil::fromUtf8(script), std::ios::binary);
        const std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        in.close();
        std::ofstream(pathutil::fromUtf8(script), std::ios::binary | std::ios::trunc) << "import apkspy\n" << body;
    }
    Settings settings;
    settings.load(pathutil::configFile("apkspy.settings"));
    err("apkspy: running against " + (s.what.empty() ? std::string("the open ApkSpy") : s.what));
    code = runScript(pythonOf(settings), pathutil::toUtf8(dir), script, {});
    fs::remove_all(dir, ec);
    return true;
}

}  // namespace

std::vector<std::string> commandLineArgs([[maybe_unused]] int argc, [[maybe_unused]] char** argv) {
    std::vector<std::string> out;
#ifdef _WIN32
    int n = 0;
    const UniqueLocal<LPWSTR> wargv(CommandLineToArgvW(GetCommandLineW(), &n));
    if (wargv)
        for (int i = 0; i < n; ++i) out.push_back(pathutil::toUtf8(fs::path(wargv.get()[i])));
#else
    for (int i = 0; i < argc; ++i) out.emplace_back(argv[i]);
#endif
    return out;
}

bool isHeadlessCommand(const std::vector<std::string>& args) {
    for (const std::string& a : args)
        if (a == "--mcp" || a == "--exec" || a == "--serve" || a == "--api" || a == "--install-skill" || a == "--help" || a == "-h") return true;
    return false;
}

int runHeadlessMcp(const std::vector<std::string>& args) {
    Options o;
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string& a = args[i];
        const auto next = [&]() -> std::string { return i + 1 < args.size() ? args[++i] : std::string(); };
        const auto optional = [&]() -> std::string { return i + 1 < args.size() && args[i + 1].rfind("--", 0) != 0 ? args[++i] : std::string(); };
        if (a == "--mcp" || a == "--serve") o.mode = a.substr(2);
        else if (a == "--exec") o.mode = "exec", o.script = optional();  // "-" or a file; an option is not a script
        else if (a == "--api") o.mode = "api", o.query = optional();
        else if (a == "--install-skill") o.mode = "install-skill", o.skillDir = optional();
        else if (a == "--project") o.projectPath = next();
        else if (a == "--apk") o.apks.push_back(next());
        else if (a == "--jadx") o.jadx = next();
        else if (a == "--adb") o.adbPath = next();
        else if (a == "--no-decompile") o.decompile = false, o.decompileSet = true;
        else if (a == "--decompile") o.decompile = true, o.decompileSet = true;
        else if (a == "--no-devices") o.withDevices = false;
        else if (a == "--analyze") o.analyze = true;
        else if (a == "--code-mode") o.codeMode = true;
        else if (a == "--help" || a == "-h") {
            err(kUsage);
            return 0;
        } else {
            err("unknown argument: " + a + "\n" + kUsage);
            return 2;
        }
    }
    if (o.mode == "api") return printApi(o);
    if (o.mode == "install-skill") return installSkill(o);
    if (o.mode == "exec" && o.script.empty()) {
        err("--exec needs a script file or - for stdin\n" + std::string(kUsage));
        return 2;
    }

#ifdef _WIN32
    SetConsoleCtrlHandler(onConsoleCtrl, TRUE);
#else
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);
#endif

    if (o.mode == "exec" && o.projectPath.empty() && o.apks.empty()) {
        int code = 0;
        if (attachAndRun(o, code)) return code;
        err("no open ApkSpy allows scripts (start one, or pass --apk / --project)");
        return 1;
    }
    if (o.mode == "exec" || o.mode == "serve") {
        o.analyze = true;                       // scripts query the bytecode: have it ready
        if (!o.decompileSet) o.decompile = false;  // jadx is slow and the API decompiles methods itself
    }

    Session session;
    if (!session.open(o)) return 1;
    McpHost host(session.workspace, session.devices.get(), false, {}, [&session] { return pythonOf(session.settings); });
    if (o.codeMode) host.server().setAdvertised(agentapi::codeModeTools());
    const auto pump = [&] {
        host.pump();
        session.workspace.update();
    };

    int code = 0;
    if (o.mode == "exec") {
        std::string url, token, error;
        const fs::path dir = pathutil::configDir() / "agent";
        std::error_code ec;
        fs::create_directories(dir, ec);
        std::string script;
        if (!host.scriptEndpoint(url, token, error) || !scripting::writeSupport(pathutil::toUtf8(dir), url, token, error) ||
            !scriptFile(o.script, dir, script)) {
            err(error.empty() ? "cannot prepare the script" : error);
            code = 1;
        } else {
            if (o.script == "-") {
                std::ifstream in(pathutil::fromUtf8(script), std::ios::binary);
                const std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
                in.close();
                std::ofstream(pathutil::fromUtf8(script), std::ios::binary | std::ios::trunc) << "import apkspy\n" << body;
            }
            code = runScript(pythonOf(session.settings), pathutil::toUtf8(dir), script, pump);
        }
    } else if (o.mode == "serve") {
        std::string url, token, error;
        const std::string what = "ApkSpy --serve (" + std::to_string(session.workspace.apkRoots().size()) + " APK(s))";
        if (!host.scriptEndpoint(url, token, error) || !agentapi::writeSession(url, token, what, error)) {
            err(error);
            code = 1;
        } else {
            err("apkspy: serving " + std::to_string(session.workspace.apkRoots().size()) + " APK(s) for --exec; Ctrl+C stops");
            while (!g_stop.load()) {
                pump();
                std::this_thread::sleep_for(std::chrono::milliseconds(host.dispatcher().hasPending() ? 0 : 5));
            }
            agentapi::removeSession();
        }
    } else {  // --mcp
        std::atomic<bool> stop{false};
        std::thread io([&] {
            runMcpStdio(host.server(), stop);
            stop = true;
        });
        err("apkspy MCP server ready (" + std::to_string(session.workspace.apkRoots().size()) + " APK(s), " +
            std::to_string(host.server().tools().size()) + " tools" + (o.codeMode ? ", code mode" : "") + ")");
        size_t logged = 0;
        while (!stop.load()) {  // owner loop: the only thread that touches the workspace
            pump();
            const auto& log = session.workspace.logLines();
            if (log.size() < logged) logged = 0;  // trimmed
            for (; logged < log.size(); ++logged) err(log[logged]);
            std::this_thread::sleep_for(std::chrono::milliseconds(host.dispatcher().hasPending() ? 0 : 5));
        }
        host.shutdown();
        io.join();
        session.close();
        return 0;
    }
    host.shutdown();
    session.close();
    return code;
}
