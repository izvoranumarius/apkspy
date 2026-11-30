#include "app/SystemTheme.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#pragma comment(lib, "advapi32.lib")
#elif defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#else
#include <atomic>
#include <chrono>
#include <fstream>
#include <thread>
#endif

namespace systemtheme {

namespace parse {

namespace {
std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
std::string trim(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    size_t i = 0;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    return s.substr(i);
}
}  // namespace

int portalReply(const std::string& text) {
    const size_t at = text.rfind("uint32");
    if (at == std::string::npos) return -1;
    const char* p = text.c_str() + at + 6;
    char* end = nullptr;
    const long v = std::strtol(p, &end, 10);
    if (end == p) return -1;
    return v == 1 ? 1 : v == 2 ? 0 : -1;  // 0: no preference
}

int gnomeColorScheme(const std::string& text) {
    const std::string t = lower(text);
    if (t.find("prefer-dark") != std::string::npos) return 1;
    if (t.find("prefer-light") != std::string::npos) return 0;
    return -1;  // 'default': the theme name decides
}

int gtkThemeName(const std::string& name) {
    std::string t = lower(trim(name));
    t.erase(std::remove(t.begin(), t.end(), '\''), t.end());
    if (t.empty()) return -1;
    return t.find("dark") != std::string::npos ? 1 : 0;  // "Adwaita-dark", "Yaru:dark"; a plain name is a light theme
}

int kdeGlobals(const std::string& text) {
    std::istringstream in(text);
    std::string line, section, scheme, background;
    while (std::getline(in, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        if (line.front() == '[') {
            section = line;
            continue;
        }
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = trim(line.substr(0, eq)), value = trim(line.substr(eq + 1));
        if (section == "[General]" && key == "ColorScheme") scheme = value;
        if (section == "[Colors:Window]" && key == "BackgroundNormal") background = value;
    }
    if (!background.empty()) {  // "r,g,b": a dark window background means a dark scheme, whatever it is called
        int r = 0, g = 0, b = 0;
        if (std::sscanf(background.c_str(), "%d,%d,%d", &r, &g, &b) == 3) return (299 * r + 587 * g + 114 * b) / 1000 < 128 ? 1 : 0;
    }
    if (!scheme.empty()) return lower(scheme).find("dark") != std::string::npos ? 1 : 0;
    return -1;
}

int appleInterfaceStyle(const char* value) {
    if (!value) return 0;  // the key only exists in dark mode
    return lower(value) == "dark" ? 1 : 0;
}

}  // namespace parse

#if !defined(_WIN32) && !defined(__APPLE__)
namespace {

std::string run(const char* command) {
    std::string out;
    FILE* p = popen(command, "r");
    if (!p) return out;
    char buf[256];
    while (std::fgets(buf, sizeof buf, p)) out += buf;
    pclose(p);
    return out;
}

std::string readFile(const std::string& path) {
    std::ifstream f(path);
    std::ostringstream s;
    s << f.rdbuf();
    return s.str();
}

// Blocking: starts up to a few short processes.
int queryLinux() {
    int v = parse::portalReply(run("dbus-send --session --print-reply=literal --reply-timeout=1000 --dest=org.freedesktop.portal.Desktop "
                                   "/org/freedesktop/portal/desktop org.freedesktop.portal.Settings.Read "
                                   "string:org.freedesktop.appearance string:color-scheme 2>/dev/null"));
    if (v >= 0) return v;
    std::string config;
    if (const char* x = std::getenv("XDG_CONFIG_HOME"); x && *x) config = x;
    else if (const char* h = std::getenv("HOME"); h && *h) config = std::string(h) + "/.config";
    const char* desktop = std::getenv("XDG_CURRENT_DESKTOP");
    const bool kde = desktop && std::strstr(desktop, "KDE");
    if (kde && !config.empty() && (v = parse::kdeGlobals(readFile(config + "/kdeglobals"))) >= 0) return v;
    if ((v = parse::gnomeColorScheme(run("gsettings get org.gnome.desktop.interface color-scheme 2>/dev/null"))) >= 0) return v;
    if (const char* t = std::getenv("GTK_THEME"); t && *t && (v = parse::gtkThemeName(t)) >= 0) return v;
    if ((v = parse::gtkThemeName(run("gsettings get org.gnome.desktop.interface gtk-theme 2>/dev/null"))) >= 0) return v;
    if (!kde && !config.empty()) v = parse::kdeGlobals(readFile(config + "/kdeglobals"));
    return v;
}

std::atomic<int> g_value{-1};
std::atomic<bool> g_busy{false};
std::atomic<long long> g_lastMs{-1000000};

}  // namespace
#endif

int prefersDark() {
#ifdef _WIN32
    DWORD value = 1, size = sizeof value;
    const LSTATUS rc = RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                                    L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &value, &size);
    if (rc != ERROR_SUCCESS) return -1;
    return value == 0 ? 1 : 0;  // AppsUseLightTheme = 0 means dark
#elif defined(__APPLE__)
    CFPreferencesAppSynchronize(kCFPreferencesAnyApplication);  // pick up a change made since the last read
    CFPropertyListRef v = CFPreferencesCopyAppValue(CFSTR("AppleInterfaceStyle"), kCFPreferencesAnyApplication);
    char buf[32] = {0};
    bool have = false;
    if (v) {
        if (CFGetTypeID(v) == CFStringGetTypeID()) have = CFStringGetCString(static_cast<CFStringRef>(v), buf, sizeof buf, kCFStringEncodingUTF8);
        CFRelease(v);
    }
    return parse::appleInterfaceStyle(have ? buf : nullptr);
#else
    // At most one query every two seconds, on its own thread; the last answer meanwhile.
    const long long now =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    if (now - g_lastMs.load() >= 2000 && !g_busy.exchange(true)) {
        g_lastMs = now;
        std::thread([] {
            g_value = queryLinux();
            g_busy = false;
        }).detach();
    }
    return g_value.load();
#endif
}

const char* presetFor(int dark) {
    if (dark < 0) return "";
    return dark ? "dark-modern" : "light";
}

}  // namespace systemtheme
