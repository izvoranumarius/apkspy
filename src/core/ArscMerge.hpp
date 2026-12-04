#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Merging the resource tables of split APKs into the base table, the way a device sees an app installed from
// splits: the density, language and ABI config splits (and feature splits) of a Play bundle each carry a
// resources.arsc with the entries of their configuration only, so the base table alone names only part of the
// app's resources.
//
// The base table is kept as it is, except for its global string pool and the key pool of the merged package,
// which grow by the split's strings and names. Each split type chunk is rewritten into the base package of the
// same id, its types matched by name, its string and key references renumbered. The chunks written use the
// plain encoding (32-bit offsets, full entries) whatever the split used (sparse, 16-bit offsets, compact).
namespace arscmerge {

struct Stats {
    size_t splits = 0;         // split tables merged
    size_t typeChunks = 0;     // type chunks added to the base
    size_t entries = 0;        // entries those chunks hold
    size_t strings = 0;        // strings added to the global pool
    size_t keys = 0;           // names added to the key pool
    size_t skippedChunks = 0;  // type chunks left out: a type or package the base does not have
    size_t skippedEntries = 0; // entries past the base type's entry count
};

// `base` and each of `splits` are resources.arsc files. On success `out` holds the merged table; a split that
// cannot be read is skipped (and counted in stats.skippedChunks as a whole). False only when `base` itself is
// not a resource table.
bool merge(const std::vector<uint8_t>& base, const std::vector<std::vector<uint8_t>>& splits, std::vector<uint8_t>& out,
           std::string& error, Stats* stats = nullptr);

}  // namespace arscmerge
