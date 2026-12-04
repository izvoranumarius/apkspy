#include "core/ArscMerge.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>

namespace arscmerge {

namespace {

constexpr uint16_t kStringPool = 0x0001;
constexpr uint16_t kTable = 0x0002;
constexpr uint16_t kPackage = 0x0200;
constexpr uint16_t kType = 0x0201;
constexpr uint16_t kTypeSpec = 0x0202;
constexpr uint32_t kNone = 0xFFFFFFFFu;
constexpr uint32_t kUtf8Flag = 1u << 8;
constexpr uint32_t kSortedFlag = 1u;
constexpr uint8_t kTypeString = 0x03;
constexpr uint32_t kMaxStrings = 4u << 20;

struct Reader {
    const std::vector<uint8_t>& d;
    bool in(size_t off, size_t len) const { return off <= d.size() && len <= d.size() - off; }
    uint8_t u8(size_t o) const { return in(o, 1) ? d[o] : 0; }
    uint16_t u16(size_t o) const { return in(o, 2) ? static_cast<uint16_t>(d[o] | d[o + 1] << 8) : 0; }
    uint32_t u32(size_t o) const {
        return in(o, 4) ? static_cast<uint32_t>(d[o]) | static_cast<uint32_t>(d[o + 1]) << 8 | static_cast<uint32_t>(d[o + 2]) << 16 |
                              static_cast<uint32_t>(d[o + 3]) << 24
                        : 0;
    }
};

void put16(std::vector<uint8_t>& o, uint32_t v) {
    o.push_back(static_cast<uint8_t>(v));
    o.push_back(static_cast<uint8_t>(v >> 8));
}
void put32(std::vector<uint8_t>& o, uint32_t v) {
    for (int i = 0; i < 4; ++i) o.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
void set32(std::vector<uint8_t>& o, size_t at, uint32_t v) {
    for (int i = 0; i < 4; ++i) o[at + static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
}

// A string pool with each string kept as encoded (length prefixes, bytes, terminator), so the strings of the
// base are written back exactly as they were.
struct Pool {
    uint32_t flags = 0;
    bool utf8() const { return (flags & kUtf8Flag) != 0; }
    std::vector<std::vector<uint8_t>> raw;
    std::vector<std::vector<uint32_t>> styles;  // span triples (name, first, last) of string i, for i < styles.size()
};

bool readPool(const Reader& r, size_t at, Pool& p) {
    if (r.u16(at) != kStringPool) return false;
    const uint16_t hs = r.u16(at + 2);
    const uint32_t size = r.u32(at + 4), count = r.u32(at + 8), styleCount = r.u32(at + 12);
    const uint32_t stringsStart = r.u32(at + 20), stylesStart = r.u32(at + 24);
    if (hs < 28 || !r.in(at, size) || count > kMaxStrings || styleCount > count) return false;
    if (!r.in(at + hs, (static_cast<size_t>(count) + styleCount) * 4)) return false;
    p.flags = r.u32(at + 16);
    const size_t end = at + size;
    p.raw.assign(count, {});
    for (uint32_t i = 0; i < count; ++i) {
        const size_t s = at + stringsStart + r.u32(at + hs + static_cast<size_t>(i) * 4);
        if (s >= end) return false;
        size_t q = s;
        if (p.utf8()) {
            if (r.u8(q++) & 0x80) q++;  // length in UTF-16 units
            size_t len = r.u8(q++);
            if (len & 0x80) len = ((len & 0x7F) << 8) | r.u8(q++);
            q += len + 1;
        } else {
            size_t len = r.u16(q);
            q += 2;
            if (len & 0x8000) {
                len = ((len & 0x7FFF) << 16) | r.u16(q);
                q += 2;
            }
            q += len * 2 + 2;
        }
        if (q > end) return false;
        p.raw[i].assign(r.d.begin() + static_cast<std::ptrdiff_t>(s), r.d.begin() + static_cast<std::ptrdiff_t>(q));
    }
    p.styles.assign(styleCount, {});
    for (uint32_t i = 0; i < styleCount; ++i) {
        size_t s = at + stylesStart + r.u32(at + hs + (static_cast<size_t>(count) + i) * 4);
        for (int guard = 0; guard < 65536 && s + 4 <= end; ++guard) {
            const uint32_t name = r.u32(s);
            if (name == kNone) break;
            if (s + 12 > end) return false;
            p.styles[i].insert(p.styles[i].end(), {name, r.u32(s + 4), r.u32(s + 8)});
            s += 12;
        }
    }
    return true;
}

// Encoded string <-> UTF-8 text, for a string that moves between pools of different encodings.
std::string decode(const std::vector<uint8_t>& raw, bool utf8) {
    std::string out;
    size_t q = 0;
    const auto at = [&](size_t k) -> uint32_t { return k < raw.size() ? raw[k] : 0; };
    if (utf8) {
        if (at(q++) & 0x80) q++;
        size_t len = at(q++);
        if (len & 0x80) len = ((len & 0x7F) << 8) | at(q++);
        for (size_t k = 0; k < len && q + k < raw.size(); ++k) out.push_back(static_cast<char>(raw[q + k]));
        return out;
    }
    size_t len = at(q) | at(q + 1) << 8;
    q += 2;
    if (len & 0x8000) {
        len = ((len & 0x7FFF) << 16) | at(q) | at(q + 1) << 8;
        q += 2;
    }
    for (size_t k = 0; k < len && q + 1 < raw.size(); ++k, q += 2) {
        uint32_t cp = at(q) | at(q + 1) << 8;
        if (cp >= 0xD800 && cp <= 0xDBFF && k + 1 < len) {
            const uint32_t lo = at(q + 2) | at(q + 3) << 8;
            if (lo >= 0xDC00 && lo <= 0xDFFF) cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00), q += 2, ++k;
        }
        if (cp < 0x80) out.push_back(static_cast<char>(cp));
        else if (cp < 0x800) out += {static_cast<char>(0xC0 | (cp >> 6)), static_cast<char>(0x80 | (cp & 0x3F))};
        else if (cp < 0x10000)
            out += {static_cast<char>(0xE0 | (cp >> 12)), static_cast<char>(0x80 | ((cp >> 6) & 0x3F)), static_cast<char>(0x80 | (cp & 0x3F))};
        else
            out += {static_cast<char>(0xF0 | (cp >> 18)), static_cast<char>(0x80 | ((cp >> 12) & 0x3F)), static_cast<char>(0x80 | ((cp >> 6) & 0x3F)),
                    static_cast<char>(0x80 | (cp & 0x3F))};
    }
    return out;
}

std::vector<uint16_t> utf16Of(const std::string& s) {
    std::vector<uint16_t> u;
    for (size_t k = 0; k < s.size();) {
        const uint8_t c = static_cast<uint8_t>(s[k]);
        uint32_t cp = c;
        size_t len = 1;
        if (c >= 0xF0 && k + 3 < s.size()) cp = (c & 7u) << 18 | (s[k + 1] & 0x3Fu) << 12 | (s[k + 2] & 0x3Fu) << 6 | (s[k + 3] & 0x3Fu), len = 4;
        else if (c >= 0xE0 && k + 2 < s.size()) cp = (c & 15u) << 12 | (s[k + 1] & 0x3Fu) << 6 | (s[k + 2] & 0x3Fu), len = 3;
        else if (c >= 0xC0 && k + 1 < s.size()) cp = (c & 31u) << 6 | (s[k + 1] & 0x3Fu), len = 2;
        if (cp >= 0x10000) cp -= 0x10000, u.push_back(static_cast<uint16_t>(0xD800 + (cp >> 10))), u.push_back(static_cast<uint16_t>(0xDC00 + (cp & 0x3FF)));
        else u.push_back(static_cast<uint16_t>(cp));
        k += len;
    }
    return u;
}

std::vector<uint8_t> encode(const std::string& text, bool utf8) {
    std::vector<uint8_t> o;
    const std::vector<uint16_t> units = utf16Of(text);
    if (utf8) {
        const auto len8 = [&](size_t n) {  // 1 or 2 bytes, at most 0x7FFF
            n = std::min<size_t>(n, 0x7FFF);
            if (n > 0x7F) o.push_back(static_cast<uint8_t>(0x80 | (n >> 8)));
            o.push_back(static_cast<uint8_t>(n & 0xFF));
        };
        const size_t bytes = std::min<size_t>(text.size(), 0x7FFF);
        len8(units.size());
        len8(bytes);
        o.insert(o.end(), text.begin(), text.begin() + static_cast<std::ptrdiff_t>(bytes));
        o.push_back(0);
        return o;
    }
    const size_t n = std::min<size_t>(units.size(), 0x7FFFFFFF);
    if (n > 0x7FFF) put16(o, static_cast<uint32_t>(0x8000 | (n >> 16)));
    put16(o, static_cast<uint32_t>(n & 0xFFFF));
    for (size_t k = 0; k < n; ++k) put16(o, units[k]);
    put16(o, 0);
    return o;
}

// Appends `from` to `to`: the index the first appended string gets. Styles follow their strings.
uint32_t append(Pool& to, const Pool& from) {
    const uint32_t offset = static_cast<uint32_t>(to.raw.size());
    for (const auto& raw : from.raw) to.raw.push_back(from.utf8() == to.utf8() ? raw : encode(decode(raw, from.utf8()), to.utf8()));
    bool styled = false;
    for (const auto& s : from.styles) styled |= !s.empty();
    if (styled) {
        to.styles.resize(offset);  // unstyled strings in between get empty span lists
        for (const auto& s : from.styles) {
            std::vector<uint32_t> spans = s;
            for (size_t k = 0; k < spans.size(); k += 3) spans[k] += offset;  // a span's name is a string of the same pool
            to.styles.push_back(std::move(spans));
        }
    }
    return offset;
}

std::vector<uint8_t> writePool(const Pool& p) {
    const uint32_t count = static_cast<uint32_t>(p.raw.size()), styleCount = static_cast<uint32_t>(p.styles.size());
    std::vector<uint8_t> strings;
    std::vector<uint32_t> offsets;
    for (const auto& raw : p.raw) {
        offsets.push_back(static_cast<uint32_t>(strings.size()));
        strings.insert(strings.end(), raw.begin(), raw.end());
    }
    while (strings.size() % 4) strings.push_back(0);
    std::vector<uint8_t> styles;
    std::vector<uint32_t> styleOffsets;
    for (const auto& spans : p.styles) {
        styleOffsets.push_back(static_cast<uint32_t>(styles.size()));
        for (uint32_t v : spans) put32(styles, v);
        put32(styles, kNone);
    }
    if (styleCount) put32(styles, kNone), put32(styles, kNone);
    std::vector<uint8_t> o;
    const uint32_t stringsStart = 28 + 4 * (count + styleCount);
    const uint32_t stylesStart = styleCount ? stringsStart + static_cast<uint32_t>(strings.size()) : 0;
    put16(o, kStringPool), put16(o, 28), put32(o, 0), put32(o, count), put32(o, styleCount), put32(o, p.flags & ~kSortedFlag);
    put32(o, stringsStart), put32(o, stylesStart);
    for (uint32_t v : offsets) put32(o, v);
    for (uint32_t v : styleOffsets) put32(o, v);
    o.insert(o.end(), strings.begin(), strings.end());
    o.insert(o.end(), styles.begin(), styles.end());
    set32(o, 4, static_cast<uint32_t>(o.size()));
    return o;
}

struct Chunk {
    size_t at = 0, size = 0;
};

std::vector<Chunk> children(const Reader& r, size_t start, size_t end) {
    std::vector<Chunk> out;
    for (size_t c = start; c + 8 <= end;) {
        const uint32_t size = r.u32(c + 4);
        if (size < 8 || c + size > end) break;
        out.push_back({c, size});
        c += size;
    }
    return out;
}

std::vector<std::string> names(const Reader& r, size_t at) {
    Pool p;
    std::vector<std::string> out;
    if (readPool(r, at, p))
        for (const auto& raw : p.raw) out.push_back(decode(raw, p.utf8()));
    return out;
}

// What a package already holds: (type id, configuration bytes, entry index). Splits of different densities repeat
// their density-independent entries; each is added once.
using Present = std::set<std::tuple<uint8_t, std::string, uint32_t>>;

// The configuration bytes of a type chunk, padded to 4 bytes as written.
std::string configOf(const Reader& r, const Chunk& c) {
    const uint16_t cheader = r.u16(c.at + 2);
    uint32_t cfgSize = r.u32(c.at + 20);
    cfgSize = std::min<uint32_t>(std::max<uint32_t>(cfgSize, 4), cheader >= 20 ? cheader - 20u : 0u);
    std::string cfg(r.d.begin() + static_cast<std::ptrdiff_t>(c.at + 20), r.d.begin() + static_cast<std::ptrdiff_t>(c.at + 20 + cfgSize));
    while (cfg.size() % 4) cfg.push_back('\0');
    return cfg;
}

// Calls f(entry index, entry offset in the file) for each entry of a type chunk, whatever its encoding.
template <typename F>
void forEachEntry(const Reader& r, const Chunk& c, F f) {
    const uint16_t cheader = r.u16(c.at + 2);
    const uint8_t flags = r.u8(c.at + 9);
    const uint32_t entryCount = r.u32(c.at + 12), entriesStart = r.u32(c.at + 16);
    const bool sparse = (flags & 0x01) != 0, offset16 = (flags & 0x02) != 0;
    const size_t idx = c.at + cheader;
    for (uint32_t e = 0; e < std::min<uint32_t>(entryCount, 65536); ++e) {
        uint32_t index = e, off;
        if (sparse) {
            index = r.u16(idx + static_cast<size_t>(e) * 4);
            off = static_cast<uint32_t>(r.u16(idx + static_cast<size_t>(e) * 4 + 2)) * 4;
        } else if (offset16) {
            const uint16_t o = r.u16(idx + static_cast<size_t>(e) * 2);
            if (o == 0xFFFF) continue;
            off = static_cast<uint32_t>(o) * 4;
        } else {
            off = r.u32(idx + static_cast<size_t>(e) * 4);
            if (off == kNone) continue;
        }
        const size_t ep = c.at + entriesStart + off;
        if (ep + 8 <= c.at + c.size) f(index, ep);
    }
}

struct BasePackage {
    Chunk chunk;
    uint16_t headerSize = 0;
    uint32_t id = 0;
    Chunk typePool, keyPool;
    Pool keys;
    std::map<std::string, uint8_t> typeIdByName;
    std::map<uint8_t, uint32_t> entryCount;  // per type id, from its type spec
    Present present;
    std::vector<std::vector<uint8_t>> added;  // type chunks from the splits
};

// One split type chunk rewritten for the base package: plain entries, keys and strings renumbered.
bool convertType(const Reader& r, const Chunk& c, uint8_t baseType, uint32_t baseCount, uint32_t keyOffset, uint32_t strOffset,
                 Present& present, std::vector<uint8_t>& out, Stats& st) {
    if (r.u16(c.at + 2) < 20) return false;
    const std::string cfg = configOf(r, c);
    const size_t end = c.at + c.size;
    std::vector<uint32_t> offsets(baseCount, kNone);
    std::vector<uint8_t> data;
    const auto value = [&](uint8_t type, uint32_t v) {
        put16(data, 8), data.push_back(0), data.push_back(type);
        put32(data, type == kTypeString ? v + strOffset : v);
    };
    size_t added = 0;
    forEachEntry(r, c, [&](uint32_t index, size_t ep) {
        if (index >= baseCount) {
            ++st.skippedEntries;
            return;
        }
        if (!present.emplace(baseType, cfg, index).second) return;  // already there (the base, or another split)
        const uint16_t esize = r.u16(ep), eflags = r.u16(ep + 2);
        offsets[index] = static_cast<uint32_t>(data.size());
        if (eflags & 0x0008) {  // compact: the key in the size field, the value type in the high byte of the flags
            put16(data, 8), put16(data, eflags & 0x0006u), put32(data, esize + keyOffset);
            value(static_cast<uint8_t>(eflags >> 8), r.u32(ep + 4));
        } else if (eflags & 0x0001) {  // a bag: parent, count, then (name, value) pairs
            const uint32_t count = r.u32(ep + 12);
            if (esize < 16 || ep + esize + static_cast<size_t>(count) * 12 > end) {
                offsets[index] = kNone;
                return;
            }
            put16(data, 16), put16(data, eflags & 0x0007u), put32(data, r.u32(ep + 4) + keyOffset);
            put32(data, r.u32(ep + 8)), put32(data, count);
            for (uint32_t k = 0; k < count; ++k) {
                const size_t m = ep + esize + static_cast<size_t>(k) * 12;
                put32(data, r.u32(m));
                value(r.u8(m + 7), r.u32(m + 8));
            }
        } else {
            if (ep + esize + 8 > end) {
                offsets[index] = kNone;
                return;
            }
            put16(data, 8), put16(data, eflags & 0x0006u), put32(data, r.u32(ep + 4) + keyOffset);
            value(r.u8(ep + esize + 3), r.u32(ep + esize + 4));
        }
        ++added;
    });
    if (!added) return false;
    const uint32_t headerSize = 20 + static_cast<uint32_t>(cfg.size());
    const uint32_t start = headerSize + 4 * baseCount;
    put16(out, kType), put16(out, headerSize), put32(out, start + static_cast<uint32_t>(data.size()));
    out.push_back(baseType), out.push_back(0), put16(out, 0);
    put32(out, baseCount), put32(out, start);
    out.insert(out.end(), cfg.begin(), cfg.end());
    for (uint32_t o : offsets) put32(out, o);
    out.insert(out.end(), data.begin(), data.end());
    st.entries += added;
    return true;
}

}  // namespace

bool merge(const std::vector<uint8_t>& base, const std::vector<std::vector<uint8_t>>& splits, std::vector<uint8_t>& out, std::string& error,
           Stats* stats) {
    Stats st;
    const Reader rb{base};
    if (base.size() < 12 || rb.u16(0) != kTable) {
        error = "the base APK's resources.arsc is not a resource table";
        return false;
    }
    const uint16_t tableHeader = rb.u16(2);
    const size_t tableEnd = std::min<size_t>(base.size(), rb.u32(4));
    const std::vector<Chunk> top = children(rb, tableHeader, tableEnd);
    Pool global;
    size_t globalIndex = top.size();
    std::vector<BasePackage> packages;
    std::vector<size_t> packageIndex(top.size(), SIZE_MAX);
    for (size_t i = 0; i < top.size(); ++i) {
        const Chunk& c = top[i];
        const uint16_t type = rb.u16(c.at);
        if (type == kStringPool && globalIndex == top.size()) {
            if (!readPool(rb, c.at, global)) {
                error = "the base table's string pool cannot be read";
                return false;
            }
            globalIndex = i;
        } else if (type == kPackage) {
            BasePackage p;
            p.chunk = c;
            p.headerSize = rb.u16(c.at + 2);
            p.id = rb.u32(c.at + 8);
            const uint32_t typeStrings = rb.u32(c.at + 268), keyStrings = rb.u32(c.at + 276);
            for (const Chunk& k : children(rb, c.at + p.headerSize, c.at + c.size)) {
                if (k.at == c.at + typeStrings) p.typePool = k;
                else if (k.at == c.at + keyStrings) p.keyPool = k;
                else if (rb.u16(k.at) == kTypeSpec) p.entryCount[rb.u8(k.at + 8)] = rb.u32(k.at + 12);
                else if (rb.u16(k.at) == kType && rb.u16(k.at + 2) >= 20) {
                    const uint8_t type = rb.u8(k.at + 8);
                    const std::string cfg = configOf(rb, k);
                    forEachEntry(rb, k, [&](uint32_t index, size_t) { p.present.emplace(type, cfg, index); });
                }
            }
            if (!p.typePool.size || !p.keyPool.size || !readPool(rb, p.keyPool.at, p.keys)) continue;  // left as it is
            const std::vector<std::string> types = names(rb, p.typePool.at);
            for (size_t t = 0; t < types.size() && t < 255; ++t) p.typeIdByName.emplace(types[t], static_cast<uint8_t>(t + 1));
            packageIndex[i] = packages.size();
            packages.push_back(std::move(p));
        }
    }
    if (globalIndex == top.size()) {
        error = "the base table has no string pool";
        return false;
    }
    const size_t baseStrings = global.raw.size();

    for (const std::vector<uint8_t>& split : splits) {
        const Reader rs{split};
        if (split.size() < 12 || rs.u16(0) != kTable) {
            ++st.skippedChunks;
            continue;
        }
        const std::vector<Chunk> stop = children(rs, rs.u16(2), std::min<size_t>(split.size(), rs.u32(4)));
        Pool sg;
        bool haveStrings = false;
        for (const Chunk& c : stop)
            if (!haveStrings && rs.u16(c.at) == kStringPool) haveStrings = readPool(rs, c.at, sg);
        uint32_t strOffset = 0;
        bool stringsAdded = false;
        bool used = false;
        for (const Chunk& c : stop) {
            if (rs.u16(c.at) != kPackage) continue;
            const uint32_t id = rs.u32(c.at + 8);
            const auto bp = std::find_if(packages.begin(), packages.end(), [&](const BasePackage& p) { return p.id == id; });
            const uint16_t hs = rs.u16(c.at + 2);
            const std::vector<Chunk> kids = children(rs, c.at + hs, c.at + c.size);
            if (bp == packages.end()) {
                for (const Chunk& k : kids) st.skippedChunks += rs.u16(k.at) == kType;
                continue;
            }
            const std::vector<std::string> types = names(rs, c.at + rs.u32(c.at + 268));
            Pool keys;
            if (!readPool(rs, c.at + rs.u32(c.at + 276), keys)) {
                for (const Chunk& k : kids) st.skippedChunks += rs.u16(k.at) == kType;
                continue;
            }
            if (!stringsAdded && haveStrings) {  // the split's strings once per split, whatever its packages
                strOffset = append(global, sg);
                stringsAdded = true;
            }
            const uint32_t keyOffset = append(bp->keys, keys);
            st.keys += keys.raw.size();
            for (const Chunk& k : kids) {
                if (rs.u16(k.at) != kType) continue;
                const uint8_t typeId = rs.u8(k.at + 8);
                const std::string name = typeId >= 1 && typeId <= types.size() ? types[typeId - 1u] : std::string();
                const auto t = bp->typeIdByName.find(name);
                const auto n = t == bp->typeIdByName.end() ? bp->entryCount.end() : bp->entryCount.find(t->second);
                std::vector<uint8_t> chunk;
                if (n == bp->entryCount.end()) {
                    ++st.skippedChunks;
                    continue;
                }
                if (!convertType(rs, k, t->second, n->second, keyOffset, strOffset, bp->present, chunk, st)) continue;  // nothing new
                bp->added.push_back(std::move(chunk));
                ++st.typeChunks;
                used = true;
            }
        }
        st.splits += used ? 1 : 0;
    }
    st.strings = global.raw.size() - baseStrings;

    // The table again: the global pool (written anew only when it grew), then each package, rebuilt when it got chunks.
    out.assign(base.begin(), base.begin() + tableHeader);
    for (size_t i = 0; i < top.size(); ++i) {
        const Chunk& c = top[i];
        if (i == globalIndex && st.strings) {
            const std::vector<uint8_t> pool = writePool(global);
            out.insert(out.end(), pool.begin(), pool.end());
            continue;
        }
        if (packageIndex[i] == SIZE_MAX || packages[packageIndex[i]].added.empty()) {
            out.insert(out.end(), base.begin() + static_cast<std::ptrdiff_t>(c.at), base.begin() + static_cast<std::ptrdiff_t>(c.at + c.size));
            continue;
        }
        const BasePackage& p = packages[packageIndex[i]];
        std::vector<uint8_t> pkg(base.begin() + static_cast<std::ptrdiff_t>(c.at), base.begin() + static_cast<std::ptrdiff_t>(c.at + p.headerSize));
        pkg.insert(pkg.end(), base.begin() + static_cast<std::ptrdiff_t>(p.typePool.at), base.begin() + static_cast<std::ptrdiff_t>(p.typePool.at + p.typePool.size));
        const std::vector<uint8_t> keyPool = writePool(p.keys);
        const uint32_t keyAt = static_cast<uint32_t>(pkg.size());
        pkg.insert(pkg.end(), keyPool.begin(), keyPool.end());
        for (const Chunk& k : children(rb, c.at + p.headerSize, c.at + c.size))
            if (k.at != p.typePool.at && k.at != p.keyPool.at)
                pkg.insert(pkg.end(), base.begin() + static_cast<std::ptrdiff_t>(k.at), base.begin() + static_cast<std::ptrdiff_t>(k.at + k.size));
        for (const auto& chunk : p.added) pkg.insert(pkg.end(), chunk.begin(), chunk.end());
        set32(pkg, 4, static_cast<uint32_t>(pkg.size()));
        set32(pkg, 268, p.headerSize);  // typeStrings: right after the header
        set32(pkg, 276, keyAt);         // keyStrings
        out.insert(out.end(), pkg.begin(), pkg.end());
    }
    set32(out, 4, static_cast<uint32_t>(out.size()));
    if (stats) *stats = st;
    return true;
}

}  // namespace arscmerge
