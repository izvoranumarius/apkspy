#pragma once
#include <string>
#include <vector>

// `apkspy --mcp ...`: runs the MCP server over stdio without a window.
// The client (Claude Code, Claude Desktop, any MCP host) launches ApkSpy as a
// subprocess; the project / APKs given on the command line are opened with
// the same Workspace the GUI uses (jadx decompilation included unless
// --no-decompile is passed). Diagnostics go to stderr - stdout carries
// protocol messages only.
//
// The same entry point runs the agent commands (see kUsage in HeadlessMcp.cpp): --exec runs a Python script with the
// apkspy API, against an open ApkSpy or the APKs given; --serve keeps a project open for them; --api prints the typed
// API; --install-skill writes a Claude Code skill.
int runHeadlessMcp(const std::vector<std::string>& args);

// True when the command line asks for one of the commands above rather than the window.
bool isHeadlessCommand(const std::vector<std::string>& args);

// UTF-8 command line arguments (wide-char aware on Windows).
std::vector<std::string> commandLineArgs(int argc, char** argv);
