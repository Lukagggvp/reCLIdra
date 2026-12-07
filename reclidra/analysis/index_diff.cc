#include "reclidra/analysis/index_diff.h"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>

namespace reclidra::analysis {
namespace {

struct VtableKey {
  std::string name;
  uint32_t offset = 0;

  bool operator==(const VtableKey& o) const noexcept {
    return offset == o.offset && name == o.name;
  }
};

struct VtableKeyHash {
  size_t operator()(const VtableKey& k) const noexcept {
    const size_t h1 = std::hash<std::string>{}(k.name);
    const size_t h2 = std::hash<uint32_t>{}(k.offset);
    return h1 ^ (h2 * 0x9E3779B97F4A7C15ULL + (h1 << 6) + (h1 >> 2));
  }
};

}  // namespace

IndexDiffResult DiffIndices(const std::vector<RttiVtableEntry>& old_vtables,
                            const std::vector<RttiVtableEntry>& new_vtables,
                            const std::vector<StringEntry>& old_strings,
                            const std::vector<StringEntry>& new_strings) {
  IndexDiffResult diff;
  diff.old_vtables_total = old_vtables.size();
  diff.new_vtables_total = new_vtables.size();
  diff.old_strings_total = old_strings.size();
  diff.new_strings_total = new_strings.size();

  // 1. Diff RTTI VTables keyed by (name, vtable_offset).
  std::unordered_map<VtableKey, const RttiVtableEntry*, VtableKeyHash> old_map;
  old_map.reserve(old_vtables.size());
  for (const auto& vt : old_vtables) {
    old_map.emplace(VtableKey{vt.name, vt.vtable_offset}, &vt);
  }

  std::unordered_set<VtableKey, VtableKeyHash> seen_in_new;
  seen_in_new.reserve(new_vtables.size());

  for (const auto& vt : new_vtables) {
    VtableKey key{vt.name, vt.vtable_offset};
    seen_in_new.insert(key);
    const auto it = old_map.find(key);
    if (it == old_map.end()) {
      diff.added_vtables.push_back(VtableDiffEntry{
          .name = vt.name,
          .vtable_offset = vt.vtable_offset,
          .old_vtable_rva = 0,
          .new_vtable_rva = vt.vtable_rva,
          .old_slot_count = 0,
          .new_slot_count = vt.slot_count,
      });
    } else if (it->second->slot_count != vt.slot_count) {
      diff.changed_slot_vtables.push_back(VtableDiffEntry{
          .name = vt.name,
          .vtable_offset = vt.vtable_offset,
          .old_vtable_rva = it->second->vtable_rva,
          .new_vtable_rva = vt.vtable_rva,
          .old_slot_count = it->second->slot_count,
          .new_slot_count = vt.slot_count,
      });
    }
  }

  for (const auto& vt : old_vtables) {
    VtableKey key{vt.name, vt.vtable_offset};
    if (seen_in_new.find(key) == seen_in_new.end()) {
      diff.removed_vtables.push_back(VtableDiffEntry{
          .name = vt.name,
          .vtable_offset = vt.vtable_offset,
          .old_vtable_rva = vt.vtable_rva,
          .new_vtable_rva = 0,
          .old_slot_count = vt.slot_count,
          .new_slot_count = 0,
      });
    }
  }

  auto sort_vt = [](std::vector<VtableDiffEntry>& v) {
    std::sort(v.begin(), v.end(),
              [](const VtableDiffEntry& a, const VtableDiffEntry& b) {
                if (a.name != b.name) {
                  return a.name < b.name;
                }
                return a.vtable_offset < b.vtable_offset;
              });
  };
  sort_vt(diff.added_vtables);
  sort_vt(diff.removed_vtables);
  sort_vt(diff.changed_slot_vtables);

  // 2. Diff unique strings.
  std::unordered_set<std::string_view> old_str_set;
  old_str_set.reserve(old_strings.size());
  for (const auto& s : old_strings) {
    old_str_set.insert(s.text);
  }

  std::unordered_set<std::string_view> new_str_set;
  new_str_set.reserve(new_strings.size());
  for (const auto& s : new_strings) {
    if (new_str_set.insert(s.text).second &&
        old_str_set.find(s.text) == old_str_set.end()) {
      diff.added_strings.push_back(s.text);
    }
  }
  for (const auto& s : old_strings) {
    if (new_str_set.find(s.text) == new_str_set.end()) {
      // Deduplicate in case old_strings has identical strings at 2 RVAs.
      if (old_str_set.erase(s.text) > 0) {
        diff.removed_strings.push_back(s.text);
      }
    }
  }

  std::sort(diff.added_strings.begin(), diff.added_strings.end());
  std::sort(diff.removed_strings.begin(), diff.removed_strings.end());
  return diff;
}

}  // namespace reclidra::analysis
