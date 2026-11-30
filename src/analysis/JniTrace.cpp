#include "analysis/JniTrace.hpp"
#include <algorithm>
#include <cctype>
#include <set>
#include "analysis/Decompiler.hpp"
#include "analysis/Jni.hpp"

namespace jnitrace {
namespace {

// Identifiers in a C expression (not inside string literals), and the string literals themselves.
void scan(const std::string& text, std::vector<std::string>& names, std::vector<std::string>& literals) {
    for (size_t i = 0; i < text.size();) {
        const char c = text[i];
        if (c == '"') {
            std::string lit;
            size_t j = i + 1;
            for (; j < text.size() && text[j] != '"'; ++j) {
                if (text[j] == '\\' && j + 1 < text.size()) lit += text[++j];
                else lit += text[j];
            }
            literals.push_back(lit);
            i = j + 1;
        } else if (std::isalpha(static_cast<unsigned char>(c)) || c == '_') {
            size_t j = i;
            while (j < text.size() && (std::isalnum(static_cast<unsigned char>(text[j])) || text[j] == '_')) ++j;
            names.push_back(text.substr(i, j - i));
            i = j;
        } else {
            ++i;
        }
    }
}

std::string hexOf(int v) {
    char b[16];
    std::snprintf(b, sizeof b, "%x", v);
    return b;
}

// The names the decompiler gives native argument `n` (integer and pointer arguments).
std::string argumentName(NativeCode::Isa isa, int n) {
    switch (isa) {
    case NativeCode::Isa::Arm64: return n < 8 ? "x" + std::to_string(n) + "|w" + std::to_string(n) : std::string();
    case NativeCode::Isa::Arm32: return n < 4 ? "r" + std::to_string(n) : "stk_" + hexOf((n - 4) * 4);
    case NativeCode::Isa::X86_64: {
        static const char* const regs[6][2] = {{"rdi", "edi"}, {"rsi", "esi"}, {"rdx", "edx"}, {"rcx", "ecx"}, {"r8", "r8d"}, {"r9", "r9d"}};
        return n < 6 ? std::string(regs[n][0]) + "|" + regs[n][1] : std::string();
    }
    case NativeCode::Isa::X86: return "fp_" + hexOf(8 + 4 * n);
    }
    return {};
}

}  // namespace

void Natives::follow(const std::vector<std::string>& lines, const std::vector<std::string>& params, std::vector<int>& logged,
                     std::vector<int>& returned, std::vector<std::string>& constants) {
    std::map<std::string, std::set<int>> origins;            // variable -> the arguments its value comes from
    std::map<std::string, std::set<std::string>> literals;   // variable -> string literals its value may be
    for (size_t i = 0; i < params.size(); ++i) {
        std::string spellings = params[i];
        for (size_t at = 0; !spellings.empty();) {
            const size_t bar = spellings.find('|', at);
            const std::string one = spellings.substr(at, bar == std::string::npos ? std::string::npos : bar - at);
            if (!one.empty()) origins[one].insert(static_cast<int>(i));
            if (bar == std::string::npos) break;
            at = bar + 1;
        }
    }
    std::set<int> toLog, toReturn;
    std::set<std::string> back;
    const auto gather = [&](const std::string& text, std::set<int>& from, std::set<std::string>& lits) {
        std::vector<std::string> names, strings;
        scan(text, names, strings);
        for (const std::string& n : names) {
            if (const auto o = origins.find(n); o != origins.end()) from.insert(o->second.begin(), o->second.end());
            if (const auto l = literals.find(n); l != literals.end()) lits.insert(l->second.begin(), l->second.end());
        }
        lits.insert(strings.begin(), strings.end());
    };
    // Flow-insensitive, repeated so values carried around loops settle.
    for (int pass = 0; pass < 3; ++pass)
        for (std::string line : lines) {
            while (!line.empty() && line.front() == ' ') line.erase(0, 1);
            if (line.rfind("return ", 0) == 0) {
                std::set<int> from;
                std::set<std::string> lits;
                gather(line.substr(7), from, lits);
                toReturn.insert(from.begin(), from.end());
                back.insert(lits.begin(), lits.end());
            }
            if (const size_t log = line.find("__android_log_"); log != std::string::npos) {
                // The arguments after the priority and the tag: the format and what it prints.
                std::set<int> from;
                std::set<std::string> lits;
                gather(line.substr(log), from, lits);
                toLog.insert(from.begin(), from.end());
            }
            const size_t eq = line.find(" = ");
            if (eq == std::string::npos || line.back() != ';') continue;
            const std::string lhs = line.substr(0, eq);
            if (lhs.find_first_of(" (*[") != std::string::npos) continue;  // a store through memory, not a variable
            std::set<int> from;
            std::set<std::string> lits;
            gather(line.substr(eq + 3), from, lits);
            origins[lhs].insert(from.begin(), from.end());
            literals[lhs].insert(lits.begin(), lits.end());
        }
    logged.assign(toLog.begin(), toLog.end());
    returned.assign(toReturn.begin(), toReturn.end());
    for (const std::string& l : back)
        if (!l.empty()) constants.push_back(l.size() > 60 ? l.substr(0, 60) + "..." : l);
}

ApkAnalysis::NativeFacts Natives::facts(const std::string& cls, const std::string& name, const std::string& proto, bool isStatic) {
    const std::string key = cls + "->" + name + proto;
    if (const auto hit = cache_.find(key); hit != cache_.end()) return hit->second;
    ApkAnalysis::NativeFacts out;
    for (const auto& lib : libs_) {
        const NativeCode::Function* f = lib->findFunction(jni::shortName(cls, name));
        if (!f) f = lib->findFunction(jni::longName(cls, name, proto));
        if (!f)
            for (const auto& r : lib->elf().jniRegistrations())
                if (r.name == name && r.signature == proto)
                    if (const NativeCode::Function* g = lib->functionAt(r.fnAddr); g && g->addr == r.fnAddr) f = g;
        if (!f) continue;
        const decompiler::Output c = decompiler::decompileNative(*lib, *f);
        if (!c.error.empty()) continue;
        // Native argument n for each Dalvik register position of the Java arguments (env first, then this / the class).
        std::map<int, int> nativeOf;  // native argument -> Dalvik position
        int position = 0, n = 1;
        if (!isStatic) nativeOf[n++] = position++;
        else ++n;
        const bool core32 = lib->isa() == NativeCode::Isa::Arm32;
        for (size_t i = 1; i < proto.size() && proto[i] != ')';) {
            const char t = proto[i];
            size_t end = i + 1;
            if (t == 'L') end = proto.find(';', i) + 1;
            else if (t == '[') {
                end = i;
                while (end < proto.size() && proto[end] == '[') ++end;
                end = proto[end] == 'L' ? proto.find(';', end) + 1 : end + 1;
            }
            const bool wide = t == 'J' || t == 'D';
            if (core32 && wide && n % 2) ++n;  // AAPCS: 64-bit values in an even register pair
            if (t != 'F' && t != 'D') nativeOf[n] = position;  // floating point travels in vector registers
            n += wide && (core32 || lib->isa() == NativeCode::Isa::X86) ? 2 : 1;
            position += wide ? 2 : 1;
            i = end;
        }
        std::vector<std::string> params(static_cast<size_t>(n));
        for (int k = 0; k < n; ++k) params[static_cast<size_t>(k)] = argumentName(lib->isa(), k);
        std::vector<std::string> text;
        for (const auto& l : c.lines) text.push_back(l.text);
        std::vector<int> logged, returned;
        follow(text, params, logged, returned, out.constants);
        for (int a : logged)
            if (const auto p = nativeOf.find(a); p != nativeOf.end()) out.logged.push_back(p->second);
        for (int a : returned)
            if (const auto p = nativeOf.find(a); p != nativeOf.end()) out.returned.push_back(p->second);
        out.found = true;
        out.implementation = NativeCode::displayName(*f);
        break;
    }
    cache_[key] = out;
    return out;
}

}  // namespace jnitrace
