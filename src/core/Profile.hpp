#pragma once
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <string>

// Developer aid: with APKSPY_PROFILE set, phases are timestamped (milliseconds since the process started) into
// the file it names, or apkspy-profile.txt in the working folder for APKSPY_PROFILE=1. Free when it is not set.
namespace prof {

inline std::chrono::steady_clock::time_point start() {
    static const std::chrono::steady_clock::time_point t = std::chrono::steady_clock::now();
    return t;
}

inline FILE* sink() {
    static FILE* f = [] {
        const char* v = std::getenv("APKSPY_PROFILE");
        if (!v || !*v) return static_cast<FILE*>(nullptr);
        return std::fopen(std::string(v) == "1" ? "apkspy-profile.txt" : v, "w");
    }();
    return f;
}

inline bool on() { return sink() != nullptr; }

inline double ms() { return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start()).count(); }

inline void mark(const std::string& what) {
    FILE* f = sink();
    if (!f) return;
    static std::mutex m;
    std::lock_guard<std::mutex> lock(m);
    std::fprintf(f, "%9.1f ms  %s\n", ms(), what.c_str());
    std::fflush(f);
}

}  // namespace prof
