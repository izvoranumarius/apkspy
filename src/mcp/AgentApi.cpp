#include "mcp/AgentApi.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include "core/Paths.hpp"
#include "core/Process.hpp"
#include "core/ScriptRunner.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace agentapi {

namespace {

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string pythonType(const Json& schema) {
    if (schema.get("enum").isArray()) {
        std::string out;
        for (const Json& v : schema.get("enum").items())
            if (v.isString()) out += (out.empty() ? "" : ", ") + ("\"" + v.asString() + "\"");
        if (!out.empty()) return "Literal[" + out + "]";
    }
    const Json& t = schema.get("type");
    const std::string type = t.isString() ? t.asString() : t.isArray() && t.size() ? t[0].asString("") : std::string();
    if (type == "string") return "str";
    if (type == "integer") return "int";
    if (type == "number") return "float";
    if (type == "boolean") return "bool";
    if (type == "array") {
        const std::string item = schema.get("items").isObject() ? pythonType(schema.get("items")) : std::string("Any");
        return "list[" + item + "]";
    }
    if (type == "object") return "dict";
    return "Any";
}

std::string pythonDefault(const Json& v) {
    if (v.isNull()) return "None";
    if (v.isBool()) return v.asBool() ? "True" : "False";
    if (v.isNumber()) return v.dump();
    if (v.isString()) return "\"" + v.asString() + "\"";
    return "None";
}

// Parameters with their schema: required ones first, each group in schema order.
std::vector<std::pair<std::string, const Json*>> parameters(const McpTool& tool, std::vector<bool>& required) {
    std::vector<std::pair<std::string, const Json*>> out;
    required.clear();
    const Json& props = tool.inputSchema.get("properties");
    if (!props.isObject()) return out;
    const Json& req = tool.inputSchema.get("required");
    const auto isRequired = [&](const std::string& name) {
        if (!req.isArray()) return false;
        return std::any_of(req.items().begin(), req.items().end(), [&](const Json& r) { return r.asString("") == name; });
    };
    for (int pass = 0; pass < 2; ++pass)
        for (const auto& [name, schema] : props.members())
            if (isRequired(name) == (pass == 0)) {
                out.emplace_back(name, &schema);
                required.push_back(pass == 0);
            }
    return out;
}

std::string pythonName(const std::string& name) {
    static const char* const kKeywords[] = {"class", "def", "from", "global", "import", "in", "is", "lambda", "pass", "return", "type", "with", "yield"};
    for (const char* k : kKeywords)
        if (name == k) return name + "_";
    return name;
}

std::string wrapText(const std::string& text, const std::string& indent, size_t width) {
    std::string out, line;
    size_t at = 0;
    while (at < text.size()) {
        const size_t end = text.find_first_of(" \n", at);
        const std::string word = text.substr(at, end == std::string::npos ? std::string::npos : end - at);
        if (!line.empty() && line.size() + 1 + word.size() > width) {
            out += indent + line + "\n";
            line.clear();
        }
        if (!word.empty()) line += (line.empty() ? "" : " ") + word;
        if (end == std::string::npos) break;
        at = end + 1;
    }
    if (!line.empty()) out += indent + line + "\n";
    return out;
}

std::string stub(const McpTool& tool, bool detailed) {
    std::string out = signature(tool) + ":\n";
    const std::string doc = detailed ? tool.description : summary(tool);
    std::string body = wrapText(doc, "    ", 100);
    if (detailed) {
        std::vector<bool> required;
        for (const auto& [name, schema] : parameters(tool, required)) {
            const std::string d = schema->get("description").asString("");
            if (!d.empty()) body += wrapText(pythonName(name) + ": " + d, "      ", 96);
        }
        if (!tool.readOnly) body += "    (changes the project)\n";
    }
    if (body.empty()) body = "    ...\n";
    // A docstring: the description, quotes escaped.
    std::string escaped;
    for (char c : body) escaped += c == '"' ? std::string("\\\"") : std::string(1, c);
    return out + "    \"\"\"" + escaped.substr(4, escaped.size() - 5) + "\"\"\"\n";
}

}  // namespace

bool isCodeModeTool(const std::string& name) { return name == "api_search" || name == "run_python"; }

std::string summary(const McpTool& tool) {
    const std::string& d = tool.description;
    size_t end = d.find(". ");
    if (end == std::string::npos) end = d.find(".\n");
    std::string s = end == std::string::npos ? d : d.substr(0, end + 1);
    if (s.size() > 220) s = s.substr(0, 217) + "...";
    return s;
}

std::string signature(const McpTool& tool) {
    std::vector<bool> required;
    const auto params = parameters(tool, required);
    std::string args;
    bool keywordOnly = false;
    for (size_t i = 0; i < params.size(); ++i) {
        const auto& [name, schema] = params[i];
        if (!args.empty()) args += ", ";
        if (!required[i] && !keywordOnly) {  // the optional ones by keyword: an agent's call stays readable
            args += "*, ";
            keywordOnly = true;
        }
        args += pythonName(name) + ": " + pythonType(*schema);
        if (!required[i]) args += " = " + pythonDefault(schema->get("default"));
    }
    return "def " + tool.name + "(" + args + ") -> dict";
}

std::string reference(const std::vector<McpTool>& tools, const std::string& query, size_t limit, bool detailed, size_t* total) {
    std::vector<std::string> words;
    for (size_t at = 0; at < query.size();) {
        const size_t end = query.find_first_of(" ,_", at);
        const std::string w = lower(query.substr(at, end == std::string::npos ? std::string::npos : end - at));
        if (!w.empty()) words.push_back(w);
        if (end == std::string::npos) break;
        at = end + 1;
    }
    std::vector<std::pair<int, const McpTool*>> hits;
    for (const McpTool& t : tools) {
        if (isCodeModeTool(t.name)) continue;  // the API itself: a script does not call these
        const std::string name = lower(t.name), text = name + " " + lower(t.description);
        int score = 0;
        bool all = true;
        for (const std::string& w : words) {
            if (name.find(w) != std::string::npos) score += 3;
            else if (text.find(w) != std::string::npos) score += 1;
            else all = false;
        }
        if (all) hits.emplace_back(score, &t);
    }
    std::stable_sort(hits.begin(), hits.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    if (total) *total = hits.size();
    std::string out;
    for (size_t i = 0; i < hits.size() && i < limit; ++i) out += stub(*hits[i].second, detailed) + "\n";
    return out;
}

std::string moduleStub(const std::vector<McpTool>& tools) {
    std::string out =
        "# apkspy: the ApkSpy API for Python (generated from ApkSpy's tools; every function returns the tool's result as a dict).\n"
        "# Optional arguments are keyword-only. A failing call raises apkspy.ApkSpyError.\n"
        "from typing import Any, Literal\n\n"
        "class ApkSpyError(RuntimeError): ...\n\n"
        "def call(tool: str, **arguments) -> dict:\n    \"\"\"Calls a tool by name.\"\"\"\n\n"
        "def tools() -> dict:\n    \"\"\"Every tool name with its description.\"\"\"\n\n"
        "def help(query: str = \"\") -> None:\n    \"\"\"Prints the signatures of the functions that match `query`.\"\"\"\n\n"
        "def shape(value: Any, depth: int = 3) -> str:\n    \"\"\"A result's layout (keys, types, list lengths, first items) without its bulk.\"\"\"\n\n";
    std::vector<const McpTool*> sorted;
    for (const McpTool& t : tools)
        if (!isCodeModeTool(t.name)) sorted.push_back(&t);
    std::sort(sorted.begin(), sorted.end(), [](const McpTool* a, const McpTool* b) { return a->name < b->name; });
    for (const McpTool* t : sorted) out += stub(*t, true) + "\n";
    return out;
}

const std::vector<std::string>& codeModeTools() {
    static const std::vector<std::string> names = {"api_search", "run_python", "list_apks"};
    return names;
}

void registerCodeModeTools(McpServer& server, CodeModeEnv env) {
    McpServer* srv = &server;
    {
        McpTool t;
        t.name = "api_search";
        t.title = "Search the apkspy Python API";
        t.description =
            "Finds functions of the apkspy Python API (every ApkSpy tool is one) and returns their typed signatures, "
            "for code you run with run_python. Every word of `query` must appear in a function's name or description "
            "(\"native xref\", \"decompile\", \"manifest\"); an empty query lists everything. `detailed` adds each "
            "parameter's description.";
        t.inputSchema = Json::obj(
            {{"type", "object"},
             {"properties", Json::obj({{"query", Json::obj({{"type", "string"}, {"description", "Words to look for; empty lists every function."}})},
                                       {"detailed", Json::obj({{"type", "boolean"}, {"description", "Add each parameter's description (default true)."}})},
                                       {"limit", Json::obj({{"type", "integer"}, {"minimum", 1}, {"maximum", 200}, {"description", "Most functions to return (default 25)."}})}})}});
        t.handler = [srv](const Json& args, McpToolContext&) -> McpToolOutcome {
            size_t total = 0;
            const std::string text = reference(srv->tools(), args.get("query").asString(""), static_cast<size_t>(args.get("limit").asInt(25)),
                                               args.get("detailed").asBool(true), &total);
            McpToolResult r;
            r.structured = Json::obj({{"matches", static_cast<long long>(total)}, {"signatures", text}});
            r.text = "# " + std::to_string(total) + " function(s) of the apkspy module" + (total > 25 ? " (narrow the query to see others)" : "") +
                     "\n" + text + "\n# Run code against them with run_python: `import apkspy` is already done.";
            return r;
        };
        server.addTool(std::move(t));
    }
    {
        McpTool t;
        t.name = "run_python";
        t.title = "Run Python against ApkSpy";
        t.description =
            "Runs a Python program with the apkspy module imported (every ApkSpy tool is apkspy.<tool>(...), see "
            "api_search) against the open project, and returns what it prints. Prefer this to many single tool calls: "
            "loop, filter and join in Python and print only what you need, e.g.\n"
            "  for m in apkspy.search_code(pattern=\"Cipher.getInstance\", limit=200)[\"matches\"]:\n"
            "      print(m[\"file\"], m[\"line\"])\n"
            "Results are dicts: print(apkspy.shape(r)) shows one's layout without its bulk. A failing call raises "
            "apkspy.ApkSpyError. The code runs as a local process with the user's rights and the interpreter set under "
            "Settings > Scripts.";
        t.readOnly = false;
        t.openWorld = true;
        t.inputSchema = Json::obj(
            {{"type", "object"},
             {"properties", Json::obj({{"code", Json::obj({{"type", "string"}, {"description", "The Python program (apkspy is imported)."}})},
                                       {"timeout_seconds", Json::obj({{"type", "integer"}, {"minimum", 1}, {"maximum", 3600}, {"description", "Killed after this long (default 300)."}})},
                                       {"max_output_chars", Json::obj({{"type", "integer"}, {"minimum", 100}, {"maximum", 1000000}, {"description", "Output beyond this is cut (default 40000)."}})}})},
             {"required", Json(Json::Array{Json("code")})}});
        t.handler = [env](const Json& args, McpToolContext&) -> McpToolOutcome {
            // Owner thread: the endpoint and the files. The script runs on the transport thread (below), so the owner
            // stays free to answer the calls the script makes back.
            std::string url, token, error;
            if (!env.endpoint || !env.endpoint(url, token, error)) return McpToolResult::error("the scripting endpoint is not available: " + error);
            if (!scripting::writeSupport(env.supportDir, url, token, error)) return McpToolResult::error(error);
            static std::atomic<unsigned> counter{0};
            const fs::path script = pathutil::fromUtf8(env.supportDir) / ("agent_" + std::to_string(++counter) + ".py");
            {
                std::ofstream out(script, std::ios::binary | std::ios::trunc);
                out << "import apkspy\n" << args.get("code").asString("") << "\n";
                if (!out) return McpToolResult::error("cannot write " + pathutil::toUtf8(script));
            }
            const std::string python = env.python ? env.python() : std::string();
            const std::vector<std::string> argv = scripting::command(python.empty() ? "python" : python, env.supportDir, pathutil::toUtf8(script));
            const int timeoutMs = static_cast<int>(args.get("timeout_seconds").asInt(300)) * 1000;
            const size_t maxChars = static_cast<size_t>(args.get("max_output_chars").asInt(40000));
            return McpToolOutcome::later([argv, timeoutMs, maxChars, script](McpToolContext& ctx) {
                const auto t0 = std::chrono::steady_clock::now();
                const proc::RunResult run = proc::run(argv, timeoutMs, maxChars, ctx.cancel);
                std::error_code ec;
                fs::remove(script, ec);
                const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                if (!run.started) return McpToolResult::error("could not start Python (" + argv.front() + "): set its path under Settings > Scripts");
                McpToolResult r;
                r.isError = run.exitCode != 0 || run.timedOut;
                std::string text = run.output;
                if (run.truncated) text += "\n... [output cut at " + std::to_string(maxChars) + " characters: print less, or raise max_output_chars]";
                if (run.timedOut) text += "\n... [killed after " + std::to_string(timeoutMs / 1000) + " s]";
                if (text.empty()) text = run.exitCode == 0 ? "(no output)" : "(no output; exit code " + std::to_string(run.exitCode) + ")";
                r.structured = Json::obj({{"exit_code", run.exitCode}, {"output", run.output}, {"truncated", run.truncated},
                                          {"timed_out", run.timedOut}, {"seconds", seconds}});
                r.text = text;
                return r;
            });
        };
        server.addTool(std::move(t));
    }
}

// ---- the session file -------------------------------------------------------------------------------------------

namespace {
long long ownPid() {
#ifdef _WIN32
    return static_cast<long long>(GetCurrentProcessId());
#else
    return static_cast<long long>(getpid());
#endif
}
}  // namespace

std::string sessionFile() { return pathutil::configFile("agent-session.json"); }

bool writeSession(const std::string& url, const std::string& token, const std::string& what, std::string& error) {
    const fs::path path = pathutil::fromUtf8(sessionFile());
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    const Json doc = Json::obj({{"url", url}, {"token", token}, {"pid", ownPid()}, {"what", what}});
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << doc.dump(true) << "\n";
        if (!out) {
            error = "cannot write " + sessionFile();
            return false;
        }
    }
    // The token is a password: only the user may read it (the config directory is already per user on Windows).
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
    return true;
}

void removeSession() {
    Session s;
    if (readSession(s) && s.pid == ownPid()) {
        std::error_code ec;
        fs::remove(pathutil::fromUtf8(sessionFile()), ec);
    }
}

bool readSession(Session& out) {
    std::ifstream in(pathutil::fromUtf8(sessionFile()), std::ios::binary);
    if (!in) return false;
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    Json j;
    if (!Json::parse(text, j) || !j.isObject()) return false;
    out.url = j.get("url").asString("");
    out.token = j.get("token").asString("");
    out.what = j.get("what").asString("");
    out.pid = j.get("pid").asInt(0);
    return !out.url.empty();
}

}  // namespace agentapi
