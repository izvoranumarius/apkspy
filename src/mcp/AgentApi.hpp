#pragma once
#include <functional>
#include <string>
#include <vector>
#include "mcp/McpServer.hpp"

// "Code mode" for AI agents: instead of one JSON tool call per step, an agent writes a short Python program
// against the `apkspy` module (every MCP tool is a function of it) and ApkSpy runs it, so loops, filters and
// joins over hundreds of classes or findings happen in one call and only the answer comes back.
//
//   api_search   the typed Python signatures of the tools that match a query (generated from their schemas),
//                loaded on demand instead of every schema up front
//   run_python   runs agent-written Python with `apkspy` imported, against the open project
//
// The same API serves a shell agent through `ApkSpy --exec script.py` (HeadlessMcp), which attaches to a running
// ApkSpy through the session file written here, and through the skill `ApkSpy --install-skill` writes.
namespace agentapi {

// "def search_code(pattern: str, apk: str = None, limit: int = 50) -> dict"
std::string signature(const McpTool& tool);
// api_search and run_python: the API itself, not part of the module's functions.
bool isCodeModeTool(const std::string& name);
// The first sentence of the tool's description.
std::string summary(const McpTool& tool);

// The tools whose name or description contain every word of `query` (all of them for an empty query), as Python
// stubs: name matches first. `detailed` adds each parameter's description. `total` receives the match count.
std::string reference(const std::vector<McpTool>& tools, const std::string& query, size_t limit, bool detailed, size_t* total = nullptr);

// The whole module as a typed stub (apkspy.pyi), for the skill's reference file.
std::string moduleStub(const std::vector<McpTool>& tools);

// The tools a code-mode MCP client is shown; the rest stay callable, from Python.
const std::vector<std::string>& codeModeTools();

struct CodeModeEnv {
    // The private endpoint the scripts call back into (McpHost::scriptEndpoint); runs on the owner thread.
    std::function<bool(std::string& url, std::string& token, std::string& error)> endpoint;
    // The Python interpreter to run (the Scripts setting), "python" when empty.
    std::function<std::string()> python;
    std::string supportDir;  // where apkspy.py and the scripts being run are written
};
void registerCodeModeTools(McpServer& server, CodeModeEnv env);

// The file a running ApkSpy (window or --serve) publishes so `ApkSpy --exec` can attach to it:
// {"url", "token", "pid", "what"} in the config directory, readable by the user only.
std::string sessionFile();
bool writeSession(const std::string& url, const std::string& token, const std::string& what, std::string& error);
// Removes the file when it is still this process's.
void removeSession();
struct Session {
    std::string url, token, what;
    long long pid = 0;
};
bool readSession(Session& out);

}  // namespace agentapi
