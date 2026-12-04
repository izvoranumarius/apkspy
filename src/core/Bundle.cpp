#include "core/Bundle.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <cstring>
#include <fstream>
#include <map>
#include "core/ApkArchive.hpp"
#include "core/ArscMerge.hpp"
#include "core/Paths.hpp"
#include "core/ProtoXml.hpp"
#include "core/SafePath.hpp"
#include "mcp/Json.hpp"

namespace bundle {

namespace fs = std::filesystem;

namespace {

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool endsWith(const std::string& s, const char* suffix) {
    const std::string suf = suffix;
    return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

std::string stemOf(const std::string& path) {
    const std::string name = pathutil::toUtf8(fs::path(pathutil::fromUtf8(path)).stem());
    return name.empty() ? "bundle" : name;
}

// "dir/split_config.arm64_v8a.apk" -> "split_config.arm64_v8a"
std::string splitLabel(const std::string& entry) {
    const size_t slash = entry.find_last_of('/');
    std::string n = slash == std::string::npos ? entry : entry.substr(slash + 1);
    if (endsWith(lower(n), ".apk")) n.resize(n.size() - 4);
    return n;
}

}  // namespace

bool isBundle(const std::string& path) {
    const std::string ext = lower(pathutil::toUtf8(fs::path(pathutil::fromUtf8(path)).extension()));
    return ext == ".xapk" || ext == ".apks" || ext == ".apkm" || ext == ".aab";
}

// An Android App Bundle holds modules (base/, feature folders) instead of APKs. Each module becomes an APK: its
// protobuf manifest converted to binary XML, dex/*.dex as classes*.dex, lib/, assets/ and root/ as they are, and res/
// with its compiled XML (layouts, drawables, menus... protobuf in a bundle) converted to binary XML too.
// resources.pb (the proto resource table) becomes a resources.arsc with every entry in every configuration.
static Result extractAab(ApkArchive& zip, const std::string& bundlePath, const fs::path& dir, const std::string& safeStem) {
    Result res;
    std::vector<std::string> modules;
    for (const auto& e : zip.entries()) {
        const size_t slash = e.path.find('/');
        if (slash == std::string::npos) continue;
        if (e.path.compare(slash, std::string::npos, "/manifest/AndroidManifest.xml") != 0) continue;
        modules.push_back(e.path.substr(0, slash));
    }
    if (modules.empty()) {
        res.error = "no module manifest inside " + bundlePath;
        return res;
    }
    std::stable_sort(modules.begin(), modules.end(), [](const std::string& a, const std::string& b) { return (a == "base") > (b == "base"); });
    std::error_code ec;
    const auto entries = zip.entries();
    for (const std::string& module : modules) {
        const bool isBase = module == "base";
        std::vector<uint8_t> pb, axml;
        std::string err;
        if (!zip.readEntry(module + "/manifest/AndroidManifest.xml", pb) || !protoxml::toBinaryXml(pb, axml, err)) {
            if (isBase) {
                res.error = "cannot convert the manifest of the base module: " + err;
                return res;
            }
            continue;
        }
        std::string safeLabel;
        if (!safepath::segment(module, safeLabel)) safeLabel = "module";
        const fs::path out = dir / (isBase ? safeStem + ".apk" : safeStem + "-" + safeLabel + ".apk");
        mz_zip_archive w{};
        if (!mz_zip_writer_init_file(&w, pathutil::toUtf8(out).c_str(), 0)) continue;
        Extracted ex;
        ex.path = pathutil::toUtf8(out);
        ex.label = isBase ? "base" : module;
        ex.base = isBase;
        mz_zip_writer_add_mem(&w, "AndroidManifest.xml", axml.data(), axml.size(), MZ_DEFAULT_LEVEL);
        {   // the proto resource table as a resources.arsc, so resource names and values resolve
            std::vector<uint8_t> table, arsc;
            std::string tableError;
            if (zip.readEntry(module + "/resources.pb", table) && protoxml::toArsc(table, arsc, tableError))
                mz_zip_writer_add_mem(&w, "resources.arsc", arsc.data(), arsc.size(), MZ_DEFAULT_LEVEL);
        }
        const std::string prefix = module + "/";
        for (const auto& e : entries) {
            if (e.path.rfind(prefix, 0) != 0 || e.path.back() == '/') continue;
            const std::string rel = e.path.substr(prefix.size());
            std::string target;
            if (rel.rfind("dex/", 0) == 0 && endsWith(rel, ".dex")) target = rel.substr(4), ex.hasCode = true;
            else if (rel.rfind("lib/", 0) == 0 || rel.rfind("assets/", 0) == 0 || rel.rfind("res/", 0) == 0) target = rel;
            else if (rel.rfind("root/", 0) == 0) target = rel.substr(5);
            else continue;
            if (rel.rfind("lib/", 0) == 0 && endsWith(rel, ".so")) ex.hasNative = true;
            std::string safe;
            if (!safepath::relativePath(target, safe)) continue;
            std::vector<uint8_t> bytes;
            if (!zip.readEntry(e.path, bytes)) continue;
            if (rel.rfind("res/", 0) == 0 && rel.rfind("res/raw", 0) != 0 && endsWith(lower(rel), ".xml")) {
                // Compiled resource XML is an aapt2 XmlNode in a bundle; res/raw keeps files as they were written.
                std::vector<uint8_t> converted;
                std::string xmlError;
                if (protoxml::toBinaryXml(bytes, converted, xmlError)) bytes = std::move(converted);
            }
            mz_zip_writer_add_mem(&w, safe.c_str(), bytes.data(), bytes.size(), MZ_DEFAULT_LEVEL);
        }
        const bool ok = mz_zip_writer_finalize_archive(&w);
        mz_zip_writer_end(&w);
        if (!ok) continue;
        if (ex.base || ex.hasCode || ex.hasNative) res.apks.push_back(std::move(ex));
        else {
            ++res.skipped;
            fs::remove(out, ec);
        }
    }
    if (res.apks.empty()) res.error = "no usable module inside " + bundlePath;
    return res;
}

// ---- .xapk / .apks / .apkm: the base with every split merged in ------------------------------------------------

namespace {

constexpr const char* kMergeFormat = "apkspy-merge 1";  // first line of the marker next to a merged APK

// An APK held in memory, read with miniz.
class MemZip {
public:
    explicit MemZip(const std::vector<uint8_t>& bytes) { ok_ = mz_zip_reader_init_mem(&z_, bytes.data(), bytes.size(), 0); }
    ~MemZip() {
        if (ok_) mz_zip_reader_end(&z_);
    }
    MemZip(const MemZip&) = delete;
    MemZip& operator=(const MemZip&) = delete;
    bool ok() const { return ok_; }
    mz_zip_archive* get() { return &z_; }
    mz_uint count() { return ok_ ? mz_zip_reader_get_num_files(&z_) : 0; }
    std::string name(mz_uint i) {
        mz_zip_archive_file_stat st;
        return mz_zip_reader_file_stat(&z_, i, &st) && !st.m_is_directory ? std::string(st.m_filename) : std::string();
    }
    bool read(mz_uint i, std::vector<uint8_t>& out) {
        size_t n = 0;
        void* p = mz_zip_reader_extract_to_heap(&z_, i, &n, 0);
        if (!p) return false;
        out.assign(static_cast<uint8_t*>(p), static_cast<uint8_t*>(p) + n);
        mz_free(p);
        return true;
    }
    int find(const char* name) { return ok_ ? mz_zip_reader_locate_file(&z_, name, nullptr, 0) : -1; }

private:
    mz_zip_archive z_{};
    bool ok_ = false;
};

// "classes.dex" -> 1, "classes7.dex" -> 7, anything else -> 0.
int dexIndex(const std::string& name) {
    if (name.rfind("classes", 0) != 0 || !endsWith(name, ".dex")) return 0;
    const std::string digits = name.substr(7, name.size() - 11);
    if (digits.empty()) return 1;
    if (!std::all_of(digits.begin(), digits.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); }) || digits.size() > 4)
        return 0;
    return std::stoi(digits);
}

// Entries of a split that belong to the split itself, not to the app.
bool splitOwnEntry(const std::string& name) {
    return name == "AndroidManifest.xml" || name == "resources.arsc" || name == "stamp-cert-sha256" || name.rfind("META-INF/", 0) == 0;
}

uint32_t le32(const uint8_t* p) { return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 | static_cast<uint32_t>(p[2]) << 16 | static_cast<uint32_t>(p[3]) << 24; }
uint64_t le64(const uint8_t* p) { return static_cast<uint64_t>(le32(p)) | static_cast<uint64_t>(le32(p + 4)) << 32; }

// Offset of the end-of-central-directory record in the last `tail` bytes, or SIZE_MAX.
size_t findEocd(const std::vector<uint8_t>& tail) {
    if (tail.size() < 22) return SIZE_MAX;
    for (size_t i = tail.size() - 22 + 1; i-- > 0;)
        if (le32(tail.data() + i) == 0x06054b50) return i;
    return SIZE_MAX;
}

// The APK Signing Block of `apk`: the bytes between its last entry and its central directory, or empty.
std::vector<uint8_t> signingBlock(const std::vector<uint8_t>& apk) {
    const size_t from = apk.size() > 65557 ? apk.size() - 65557 : 0;
    const std::vector<uint8_t> tail(apk.begin() + static_cast<std::ptrdiff_t>(from), apk.end());
    const size_t e = findEocd(tail);
    if (e == SIZE_MAX) return {};
    const uint64_t cd = le32(tail.data() + e + 16);
    if (cd < 32 || cd > apk.size() || std::memcmp(apk.data() + cd - 16, "APK Sig Block 42", 16) != 0) return {};
    const uint64_t size = le64(apk.data() + cd - 24);
    if (size < 24 || size + 8 > cd || le64(apk.data() + cd - size - 8) != size) return {};
    return std::vector<uint8_t>(apk.begin() + static_cast<std::ptrdiff_t>(cd - size - 8), apk.begin() + static_cast<std::ptrdiff_t>(cd));
}

// Puts `block` in front of the central directory of the zip at `file` (rewriting the file), as apksigner does.
bool insertSigningBlock(const fs::path& file, const std::vector<uint8_t>& block) {
    std::error_code ec;
    const uintmax_t size = fs::file_size(file, ec);
    if (ec || size < 22 || size > 0xFFFFFFFFull) return false;
    std::ifstream in(file, std::ios::binary);
    const size_t tailLen = static_cast<size_t>(std::min<uintmax_t>(size, 65557));
    std::vector<uint8_t> tail(tailLen);
    in.seekg(static_cast<std::streamoff>(size - tailLen));
    in.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(tailLen));
    const size_t e = findEocd(tail);
    if (!in || e == SIZE_MAX) return false;
    const uint64_t eocdAt = size - tailLen + e;
    const uint32_t cd = le32(tail.data() + e + 16);
    if (cd == 0xFFFFFFFFu || cd > eocdAt) return false;  // zip64: left alone
    fs::path tmp = file;
    tmp += ".sig";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        std::vector<char> buf(1 << 20);
        const auto copy = [&](uint64_t from, uint64_t to) {
            in.clear();
            in.seekg(static_cast<std::streamoff>(from));
            for (uint64_t left = to - from; left && in && out;) {
                const auto n = static_cast<std::streamsize>(std::min<uint64_t>(left, buf.size()));
                in.read(buf.data(), n);
                out.write(buf.data(), n);
                left -= static_cast<uint64_t>(n);
            }
        };
        copy(0, cd);
        out.write(reinterpret_cast<const char*>(block.data()), static_cast<std::streamsize>(block.size()));
        copy(cd, eocdAt);
        std::vector<uint8_t> eocd(tail.begin() + static_cast<std::ptrdiff_t>(e), tail.end());
        const uint32_t moved = cd + static_cast<uint32_t>(block.size());
        for (int i = 0; i < 4; ++i) eocd[16 + static_cast<size_t>(i)] = static_cast<uint8_t>(moved >> (8 * i));
        out.write(reinterpret_cast<const char*>(eocd.data()), static_cast<std::streamsize>(eocd.size()));
        if (!in || !out) return false;
    }
    in.close();
    fs::rename(tmp, file, ec);
    return !ec;
}

std::string joinList(const Json& arr, size_t limit) {
    std::string out;
    size_t n = 0;
    for (const Json& v : arr.isArray() ? arr.items() : Json::Array{}) {
        if (!v.isString()) continue;
        if (n++ == limit) {
            out += ", ...";
            break;
        }
        out += (out.empty() ? "" : ", ") + v.asString();
    }
    return out;
}

// A short name for the bundle's files and project group: "<package>-<version>" from its metadata ("" if none).
std::string nameFromMetadata(ApkArchive& zip) {
    std::vector<uint8_t> bytes;
    Json j;
    std::string pkg, version;
    if (zip.readEntry("info.json", bytes) && Json::parse(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()), j) && j.isObject())
        pkg = j.get("pname").asString(""), version = j.get("release_version").asString("");
    else if (zip.readEntry("manifest.json", bytes) && Json::parse(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()), j) &&
             j.isObject())
        pkg = j.get("package_name").asString(""), version = j.get("version_name").asString("");
    if (pkg.empty()) return {};
    return version.empty() ? pkg : pkg + "-" + version;
}

// What the bundle says about itself: APKMirror's info.json, or an XAPK's manifest.json.
std::string describeBundle(ApkArchive& zip) {
    std::vector<uint8_t> bytes;
    Json j;
    std::string s;
    if (zip.readEntry("info.json", bytes) && Json::parse(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()), j) && j.isObject()) {
        s = j.get("app_name").asString("") + " " + j.get("release_version").asString("");
        if (const std::string code = j.get("versioncode").asString(""); !code.empty()) s += " (" + code + ")";
        if (const std::string pkg = j.get("pname").asString(""); !pkg.empty()) s += ", " + pkg;
        if (const std::string api = j.get("min_api").asString(""); !api.empty()) s += ", Android API " + api + "+";
        if (const std::string arches = joinList(j.get("arches"), 8); !arches.empty()) s += "; ABIs " + arches;
        if (const Json& d = j.get("dpis"); d.isArray() && d.size()) s += "; " + std::to_string(d.size()) + " densities";
        if (const Json& l = j.get("languages"); l.isArray() && l.size()) s += "; " + std::to_string(l.size()) + " languages";
    } else if (zip.readEntry("manifest.json", bytes) && Json::parse(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()), j) &&
               j.isObject()) {
        s = j.get("name").asString("") + " " + j.get("version_name").asString("");
        if (const Json& code = j.get("version_code"); !code.isNull())
            s += " (" + (code.isString() ? code.asString() : std::to_string(code.asInt())) + ")";
        if (const std::string pkg = j.get("package_name").asString(""); !pkg.empty()) s += ", " + pkg;
        if (const Json& api = j.get("min_sdk_version"); !api.isNull())
            s += ", Android API " + (api.isString() ? api.asString() : std::to_string(api.asInt())) + "+";
    }
    while (!s.empty() && s.front() == ' ') s.erase(s.begin());
    return s == " " ? std::string() : s;
}

}  // namespace

// The base APK with every split merged in (see Bundle.hpp).
static Result mergeApks(ApkArchive& zip, const std::string& bundlePath, const fs::path& dir, const std::string& safeStem) {
    Result res;
    res.summary = describeBundle(zip);
    // Inner APKs (anywhere in the bundle). base.apk (or the entry without a "split"/"config" in its name) is the base.
    std::vector<std::string> inner;
    for (const auto& e : zip.entries())
        if (endsWith(lower(e.path), ".apk")) inner.push_back(e.path);
    if (inner.empty()) {
        res.error = "no APK inside " + bundlePath;
        return res;
    }
    const auto looksSplit = [](const std::string& entry) {
        const std::string l = lower(splitLabel(entry));
        return l.find("split") != std::string::npos || l.find("config.") != std::string::npos;
    };
    size_t baseIndex = inner.size();
    for (size_t k = 0; k < inner.size() && baseIndex == inner.size(); ++k)
        if (lower(splitLabel(inner[k])) == "base") baseIndex = k;
    for (size_t k = 0; k < inner.size() && baseIndex == inner.size(); ++k)
        if (!looksSplit(inner[k])) baseIndex = k;
    if (baseIndex == inner.size()) baseIndex = 0;
    std::rotate(inner.begin(), inner.begin() + static_cast<std::ptrdiff_t>(baseIndex), inner.begin() + static_cast<std::ptrdiff_t>(baseIndex) + 1);

    std::error_code ec;
    const fs::path out = dir / (safeStem + ".apk");
    fs::path marker = out;
    marker += ".merge";
    Extracted ex;
    ex.path = pathutil::toUtf8(out);
    ex.label = "base";
    ex.base = true;
    const auto finish = [&]() {
        ApkArchive merged;
        if (merged.open(ex.path))
            for (const auto& e : merged.entries()) {
                if (e.path.rfind("classes", 0) == 0 && endsWith(e.path, ".dex")) ex.hasCode = true;
                if (e.path.rfind("lib/", 0) == 0 && endsWith(e.path, ".so")) ex.hasNative = true;
            }
        res.apks.push_back(ex);
        return res;
    };
    // A previous merge of the same bundle (same name and size, same merge format): reuse it.
    if (std::ifstream m(marker); m && fs::exists(out, ec)) {
        std::string line;
        if (std::getline(m, line) && line == kMergeFormat && std::getline(m, line)) {
            res.merged = std::atoi(line.c_str());
            while (std::getline(m, line))
                if (!line.empty()) res.notes.push_back(line);
            return finish();
        }
    }

    std::vector<uint8_t> baseBytes;
    if (!zip.readEntry(inner.front(), baseBytes)) {
        res.error = "cannot read " + inner.front() + " inside " + bundlePath;
        return res;
    }
    MemZip base(baseBytes);
    if (!base.ok()) {
        res.error = inner.front() + " inside " + bundlePath + " is not a zip";
        return res;
    }

    // First pass: the splits' resource tables, merged into the base's.
    std::vector<uint8_t> table;
    bool haveTable = false;
    if (const int at = base.find("resources.arsc"); at >= 0) {
        std::vector<std::vector<uint8_t>> splitTables;
        for (size_t k = 1; k < inner.size(); ++k) {
            std::vector<uint8_t> bytes;
            if (!zip.readEntry(inner[k], bytes)) continue;
            MemZip split(bytes);
            std::vector<uint8_t> t;
            if (const int st = split.find("resources.arsc"); st >= 0 && split.read(static_cast<mz_uint>(st), t)) splitTables.push_back(std::move(t));
        }
        std::vector<uint8_t> baseTable;
        std::string err;
        arscmerge::Stats stats;
        if (base.read(static_cast<mz_uint>(at), baseTable) && arscmerge::merge(baseTable, splitTables, table, err, &stats)) {
            haveTable = true;
            if (stats.typeChunks)
                res.notes.push_back("resources: " + std::to_string(stats.entries) + " entries from " + std::to_string(stats.splits) + " split(s) merged into the base table");
            if (stats.skippedChunks || stats.skippedEntries)
                res.notes.push_back("resources: " + std::to_string(stats.skippedChunks) + " type chunk(s) and " + std::to_string(stats.skippedEntries) +
                                    " entry(ies) of the splits have no place in the base table and were left out");
        } else if (!splitTables.empty()) {
            res.notes.push_back("resources: the splits' tables could not be merged (" + err + "); the base table is kept as it is");
        }
    }

    // Second pass: the base's entries (its table replaced by the merged one), then each split's own files.
    fs::path tmp = out;
    tmp += ".tmp";
    mz_zip_archive w{};
    if (!mz_zip_writer_init_file(&w, pathutil::toUtf8(tmp).c_str(), 0)) {
        res.error = "cannot write " + pathutil::toUtf8(tmp);
        return res;
    }
    std::map<std::string, uint32_t> names;  // entry -> CRC-32 of its content
    const auto crcOf = [](MemZip& z, mz_uint i) {
        mz_zip_archive_file_stat st;
        return mz_zip_reader_file_stat(z.get(), i, &st) ? st.m_crc32 : 0u;
    };
    int nextDex = 1;
    for (mz_uint i = 0; i < base.count(); ++i) {
        const std::string name = base.name(i);
        if (name.empty() || !names.emplace(name, crcOf(base, i)).second) continue;
        nextDex = std::max(nextDex, dexIndex(name) + 1);
        if (name == "resources.arsc" && haveTable) mz_zip_writer_add_mem(&w, name.c_str(), table.data(), table.size(), MZ_NO_COMPRESSION);
        else mz_zip_writer_add_from_zip_reader(&w, base.get(), i);
    }
    size_t repeated = 0, conflicts = 0, files = 0, dexes = 0;
    for (size_t k = 1; k < inner.size(); ++k) {
        std::vector<uint8_t> bytes;
        if (!zip.readEntry(inner[k], bytes)) {
            res.notes.push_back("cannot read " + inner[k] + ": left out");
            continue;
        }
        MemZip split(bytes);
        if (!split.ok()) {
            res.notes.push_back(inner[k] + " is not a zip: left out");
            continue;
        }
        for (mz_uint i = 0; i < split.count(); ++i) {
            std::string name = split.name(i);
            if (name.empty() || splitOwnEntry(name)) continue;
            std::string safe;
            if (!safepath::relativePath(name, safe)) continue;
            if (dexIndex(name)) {  // a feature split's code: after the base's dex files
                std::vector<uint8_t> dex;
                if (!split.read(i, dex)) continue;
                const std::string renamed = "classes" + std::to_string(nextDex++) + ".dex";
                names.emplace(renamed, 0u);
                mz_zip_writer_add_mem(&w, renamed.c_str(), dex.data(), dex.size(), MZ_DEFAULT_LEVEL);
                ++dexes;
                continue;
            }
            if (const auto [it, fresh] = names.emplace(name, crcOf(split, i)); !fresh) {
                ++(it->second == crcOf(split, i) ? repeated : conflicts);  // density splits repeat their density-free files
                continue;
            }
            mz_zip_writer_add_from_zip_reader(&w, split.get(), i);
            ++files;
        }
        ++res.merged;
    }
    const bool ok = mz_zip_writer_finalize_archive(&w);
    mz_zip_writer_end(&w);
    if (!ok) {
        fs::remove(tmp, ec);
        res.error = "cannot write the merged APK " + pathutil::toUtf8(out);
        return res;
    }
    res.notes.push_back("files: " + std::to_string(files) + " from " + std::to_string(res.merged) + " split(s)" +
                        (dexes ? ", " + std::to_string(dexes) + " dex file(s) of feature splits" : std::string()) +
                        (repeated ? ", " + std::to_string(repeated) + " identical copies skipped" : std::string()) +
                        (conflicts ? ", " + std::to_string(conflicts) + " that differ from a file of the same name (the first kept)" : std::string()));
    if (const std::vector<uint8_t> block = signingBlock(baseBytes); !block.empty() && !insertSigningBlock(tmp, block))
        res.notes.push_back("the base's signing block could not be kept: the signer is not shown");
    fs::rename(tmp, out, ec);
    if (ec) {
        res.error = "cannot write the merged APK " + pathutil::toUtf8(out);
        return res;
    }
    if (std::ofstream m(marker, std::ios::trunc); m) {
        m << kMergeFormat << "\n" << res.merged << "\n";
        for (const std::string& n : res.notes) m << n << "\n";
    }
    return finish();
}

Result extract(const std::string& bundlePath, const std::string& destRoot) {
    Result res;
    ApkArchive zip;
    if (!zip.open(bundlePath)) {
        res.error = "cannot open " + bundlePath;
        return res;
    }
    std::error_code ec;
    const uintmax_t size = fs::file_size(pathutil::fromUtf8(bundlePath), ec);
    // Named after the app when the bundle says which ("com.example-1.2"), else after the file. Kept short: store
    // file names (APKMirror's run to ~100 characters) appear twice in the path, which must stay under MAX_PATH.
    std::string stem = nameFromMetadata(zip);
    if (stem.empty()) stem = stemOf(bundlePath);
    if (stem.size() > 48) stem.resize(48);
    // Directory per bundle: the stem is sanitised like any archive-derived name.
    std::string safeStem;
    if (!safepath::segment(stem, safeStem)) safeStem = "bundle";
    const fs::path dir = pathutil::fromUtf8(destRoot) / (safeStem + "_" + std::to_string(size));
    fs::create_directories(dir, ec);
    if (ec) {
        res.error = "cannot create " + pathutil::toUtf8(dir);
        return res;
    }

    if (lower(pathutil::toUtf8(fs::path(pathutil::fromUtf8(bundlePath)).extension())) == ".aab") return extractAab(zip, bundlePath, dir, safeStem);

    return mergeApks(zip, bundlePath, dir, safeStem);
}

}  // namespace bundle
