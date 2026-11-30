#pragma once
#include <map>
#include <memory>
#include <string>
#include <vector>
#include "analysis/ApkAnalysis.hpp"
#include "analysis/NativeCode.hpp"

// The native side of the log tracer: for a Java `native` method, finds its implementation in the app's libraries
// (the Java_ export, or a RegisterNatives table entry with the same name and signature), decompiles it, and follows
// the Java arguments through the C: which reach __android_log_*, which come back, and which string constants it
// returns. It answers ApkAnalysis::NativeOracle.
namespace jnitrace {

class Natives {
public:
    explicit Natives(std::vector<std::shared_ptr<const NativeCode>> libraries) : libs_(std::move(libraries)) {}

    ApkAnalysis::NativeFacts facts(const std::string& cls, const std::string& name, const std::string& proto, bool isStatic);

    // The data flow facts() runs over decompiled C: `params[i]` names native argument i (several spellings separated
    // by '|', e.g. "x2|w2"). `logged` / `returned` receive argument numbers, `constants` the string literals returned.
    static void follow(const std::vector<std::string>& lines, const std::vector<std::string>& params, std::vector<int>& logged,
                       std::vector<int>& returned, std::vector<std::string>& constants);

private:
    std::vector<std::shared_ptr<const NativeCode>> libs_;
    std::map<std::string, ApkAnalysis::NativeFacts> cache_;
};

}  // namespace jnitrace
