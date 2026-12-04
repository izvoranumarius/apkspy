#pragma once
#include <string>
#include <vector>

// App bundles: .xapk, .apks and .apkm are zip files holding a base APK and split APKs (ABI, density, language
// and feature splits); .aab is an Android App Bundle (modules in protobuf form). ApkSpy analyses APKs, so
// opening a bundle turns it into APKs:
//   .xapk / .apks / .apkm: ONE APK, the base with every split merged into it, the way a device sees the app
//   once its splits are installed: the native libraries of every ABI, the files of every density and language,
//   their resource tables merged into the base's (see ArscMerge), and the dex files of feature splits. The
//   base's signing block is kept, so the signer is still shown (the signature itself no longer matches).
//   .aab: one APK per module (a module is a self-contained piece, not a split of the base).
//
// Entry names come from archive content, so they pass through the SafePath
// module: nothing is ever written outside the destination directory.
namespace bundle {

// True for a bundle file name (by extension, case-insensitive).
bool isBundle(const std::string& path);

struct Extracted {
    std::string path;   // the extracted APK
    std::string label;  // "base", or the module's name
    bool base = false;
    bool hasCode = false;    // contains classes*.dex
    bool hasNative = false;  // contains lib/**/*.so
};

struct Result {
    std::vector<Extracted> apks;  // base first (for an .xapk / .apks / .apkm, the only one)
    int skipped = 0;              // modules left out (.aab: modules with neither code nor native code)
    int merged = 0;               // splits merged into the base APK
    std::vector<std::string> notes;  // what the merge did or could not do, one line each
    std::string summary;          // the bundle's own description (APKMirror info.json, XAPK manifest.json), "" if none
    std::string error;
    bool ok() const { return error.empty() && !apks.empty(); }
};

// Turns `bundlePath` into APKs under `destRoot`/<stem>_<size>/ (see above). The APK is named "<stem>.apk" so it
// gets a readable group name in the project. A previous result for the same bundle is reused.
Result extract(const std::string& bundlePath, const std::string& destRoot);

}  // namespace bundle
