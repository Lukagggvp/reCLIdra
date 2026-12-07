#include "reclidra/analysis/rtti_analyzer.h"

#ifdef _WIN32
#include <windows.h>
#endif

#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace reclidra::analysis {
namespace {

struct TypeDescriptorRecord {
  uint32_t td_rva = 0;
  std::string mangled;
  std::string name;
};

struct ColRecord {
  uint32_t col_rva = 0;
  uint32_t vtable_offset = 0;
  uint32_t td_rva = 0;
  uint32_t chd_rva = 0;
};

[[nodiscard]] bool IsRttiNameChar(uint8_t b) noexcept {
  return b >= 0x21 && b <= 0x7E;
}

#ifdef _WIN32
using UnDecorateSymbolNameFn = DWORD(__stdcall*)(const char*, char*, DWORD,
                                                 DWORD);

[[nodiscard]] UnDecorateSymbolNameFn GetUnDecorateFn() noexcept {
  static const UnDecorateSymbolNameFn kFn = []() -> UnDecorateSymbolNameFn {
    HMODULE mod = LoadLibraryA("dbghelp.dll");
    if (mod == nullptr) {
      return nullptr;
    }
    return reinterpret_cast<UnDecorateSymbolNameFn>(
        GetProcAddress(mod, "UnDecorateSymbolName"));
  }();
  return kFn;
}

[[nodiscard]] std::string DemangleTemplateWithDbgHelp(
    std::string_view mangled) {
  const auto fn = GetUnDecorateFn();
  if (fn == nullptr || mangled.size() < 4) {
    return {};
  }
  // Construct `??_R0<mangled_without_leading_dot>` so UnDecorateSymbolName
  // formats it as `" ?? class Foo<Bar>"`.
  std::string decorated = "??_R0";
  if (mangled[0] == '.') {
    decorated.append(mangled.substr(1));
  } else {
    decorated.append(mangled);
  }

  char buf[1024];
  // UNDNAME_NO_ACCESS_SPECIFIERS (0x0080) | UNDNAME_NO_MS_KEYWORDS (0x0002)
  constexpr DWORD kFlags = 0x0082U;
  const DWORD written = fn(decorated.c_str(), buf, sizeof(buf), kFlags);
  if (written == 0 || written >= sizeof(buf)) {
    return {};
  }
  std::string_view res(buf, written);
  while (!res.empty() && res.front() == ' ') {
    res.remove_prefix(1);
  }
  if (res.starts_with("?? ")) {
    res.remove_prefix(3);
  }
  constexpr std::string_view kSuffix = " `RTTI Type Descriptor'";
  if (res.ends_with(kSuffix)) {
    res.remove_suffix(kSuffix.size());
  }
  if (res.starts_with("class ")) {
    res.remove_prefix(6);
  } else if (res.starts_with("struct ")) {
    res.remove_prefix(7);
  } else if (res.starts_with("enum ")) {
    res.remove_prefix(5);
  } else if (res.starts_with("union ")) {
    res.remove_prefix(6);
  }
  if (res.empty() || res == decorated) {
    return {};
  }
  return std::string(res);
}
#endif

}  // namespace

std::string DemangleMsvcRttiName(std::string_view mangled) {
  std::string_view sv = mangled;
  if (sv.starts_with(".?AV") || sv.starts_with(".?AU") ||
      sv.starts_with(".?AW")) {
    sv.remove_prefix(4);
  }
  while (sv.ends_with("@@")) {
    sv.remove_suffix(2);
  }
  if (sv.empty()) {
    return std::string(mangled);
  }
  // Demangle MSVC template encodings (`?$`) via dbghelp.dll when available.
  if (sv.find("?$") != std::string_view::npos) {
#ifdef _WIN32
    if (std::string demangled = DemangleTemplateWithDbgHelp(mangled);
        !demangled.empty()) {
      return demangled;
    }
#endif
    return std::string(sv);
  }

  std::vector<std::string_view> parts;
  size_t pos = 0;
  while (pos < sv.size()) {
    const size_t at = sv.find('@', pos);
    if (at == std::string_view::npos) {
      if (pos < sv.size()) {
        parts.push_back(sv.substr(pos));
      }
      break;
    }
    if (at > pos) {
      parts.push_back(sv.substr(pos, at - pos));
    }
    pos = at + 1;
  }
  if (parts.empty()) {
    return std::string(mangled);
  }

  std::string out;
  for (size_t i = parts.size(); i > 0; --i) {
    if (!out.empty()) {
      out.append("::");
    }
    out.append(parts[i - 1]);
  }
  return out;
}

std::vector<RttiVtableEntry> ScanMsvcRtti(const pe::PeImage& image) {
  // Step 1: Discover all TypeDescriptors by scanning for ".?AV" / ".?AU".
  std::unordered_map<uint32_t, TypeDescriptorRecord> td_by_rva;
  td_by_rva.reserve(16384);

  for (const auto& sec : image.sections()) {
    if (sec.IsExecutable() || !sec.IsReadable()) {
      continue;
    }
    if (sec.name == ".pdata" || sec.name == ".reloc" || sec.name == ".rsrc") {
      continue;
    }
    const auto data = image.SectionBytes(sec);
    if (data.size() < 0x18) {
      continue;
    }

    size_t pos = 0x10;
    while (pos + 6 < data.size()) {
      const void* dot =
          std::memchr(data.data() + pos, '.', data.size() - pos - 5);
      if (dot == nullptr) {
        break;
      }
      const size_t idx =
          static_cast<size_t>(static_cast<const uint8_t*>(dot) - data.data());
      pos = idx + 1;

      if (idx < 0x10 || data[idx + 1] != '?' || data[idx + 2] != 'A' ||
          (data[idx + 3] != 'V' && data[idx + 3] != 'U')) {
        continue;
      }

      // Extract null-terminated mangled name.
      size_t end = idx;
      constexpr size_t kMaxNameLen = 384;
      while (end < data.size() && (end - idx) < kMaxNameLen &&
             data[end] != 0 && IsRttiNameChar(data[end])) {
        ++end;
      }
      if (end >= data.size() || data[end] != 0 || (end - idx) < 6) {
        continue;
      }
      const std::string_view mangled(
          reinterpret_cast<const char*>(data.data() + idx), end - idx);
      if (!mangled.ends_with("@@")) {
        continue;
      }

      const uint32_t td_rva =
          sec.virtual_address + static_cast<uint32_t>(idx - 0x10);
      if (td_by_rva.find(td_rva) == td_by_rva.end()) {
        TypeDescriptorRecord rec;
        rec.td_rva = td_rva;
        rec.mangled = std::string(mangled);
        rec.name = DemangleMsvcRttiName(mangled);
        td_by_rva.emplace(td_rva, std::move(rec));
      }
    }
  }

  if (td_by_rva.empty()) {
    return {};
  }

  // Step 2: Discover all x64 CompleteObjectLocators (signature == 1 and
  // self_rva == col_rva, pTypeDescriptor in td_by_rva).
  std::vector<ColRecord> cols;
  cols.reserve(td_by_rva.size());
  std::unordered_map<uint64_t, size_t> col_va_to_idx;
  col_va_to_idx.reserve(td_by_rva.size());

  for (const auto& sec : image.sections()) {
    if (sec.IsExecutable() || !sec.IsReadable() || sec.IsWritable()) {
      continue;
    }
    const auto data = image.SectionBytes(sec);
    if (data.size() < 24) {
      continue;
    }

    for (size_t off = 0; off + 24 <= data.size(); off += 4) {
      uint32_t fields[6]{};
      std::memcpy(fields, data.data() + off, 24);
      if (fields[0] != 1U) {
        continue;
      }
      const uint32_t col_rva =
          sec.virtual_address + static_cast<uint32_t>(off);
      if (fields[5] != col_rva) {
        continue;
      }
      if (td_by_rva.find(fields[3]) == td_by_rva.end()) {
        continue;
      }

      const size_t col_idx = cols.size();
      cols.push_back(ColRecord{
          .col_rva = col_rva,
          .vtable_offset = fields[1],
          .td_rva = fields[3],
          .chd_rva = fields[4],
      });
      col_va_to_idx.emplace(image.image_base() + col_rva, col_idx);
    }
  }

  if (cols.empty()) {
    return {};
  }

  // Step 3: Locate VTables by scanning read-only sections for QWORD pointers
  // matching `image_base + col_rva`.
  std::vector<RttiVtableEntry> results;
  results.reserve(cols.size());
  std::unordered_set<uint32_t> meta_rvas;
  meta_rvas.reserve(cols.size());

  struct PendingVtable {
    uint32_t vtable_rva = 0;
    size_t col_idx = 0;
  };
  std::vector<PendingVtable> pending;
  pending.reserve(cols.size());

  for (const auto& sec : image.sections()) {
    if (sec.IsExecutable() || !sec.IsReadable() || sec.IsWritable()) {
      continue;
    }
    const auto data = image.SectionBytes(sec);
    if (data.size() < 16) {
      continue;
    }

    for (size_t off = 0; off + 16 <= data.size(); off += 8) {
      uint64_t qword = 0;
      std::memcpy(&qword, data.data() + off, 8);
      const auto it = col_va_to_idx.find(qword);
      if (it == col_va_to_idx.end()) {
        continue;
      }
      // Verify first vtable slot points to executable code.
      uint64_t first_slot_va = 0;
      std::memcpy(&first_slot_va, data.data() + off + 8, 8);
      const auto first_slot_rva = image.VaToRva(first_slot_va);
      if (!first_slot_rva.has_value() ||
          !image.IsExecutableRva(*first_slot_rva)) {
        continue;
      }

      const uint32_t meta_rva =
          sec.virtual_address + static_cast<uint32_t>(off);
      meta_rvas.insert(meta_rva);
      pending.push_back(PendingVtable{
          .vtable_rva = meta_rva + 8,
          .col_idx = it->second,
      });
    }
  }

  // Step 4: Count slots and resolve ClassHierarchyDescriptor base classes.
  for (const auto& pv : pending) {
    const ColRecord& col = cols[pv.col_idx];
    const auto td_it = td_by_rva.find(col.td_rva);
    if (td_it == td_by_rva.end()) {
      continue;
    }

    uint32_t slot_count = 0;
    constexpr uint32_t kMaxSlots = 512;
    for (uint32_t i = 0; i < kMaxSlots; ++i) {
      const uint32_t slot_rva = pv.vtable_rva + i * 8;
      if (i > 0 && meta_rvas.find(slot_rva) != meta_rvas.end()) {
        break;
      }
      const auto fn_va = image.ReadU64(slot_rva);
      if (!fn_va.has_value()) {
        break;
      }
      const auto fn_rva = image.VaToRva(*fn_va);
      if (!fn_rva.has_value() || !image.IsExecutableRva(*fn_rva)) {
        break;
      }
      ++slot_count;
    }

    RttiVtableEntry entry;
    entry.name = td_it->second.name;
    entry.mangled_name = td_it->second.mangled;
    entry.td_rva = col.td_rva;
    entry.col_rva = col.col_rva;
    entry.vtable_rva = pv.vtable_rva;
    entry.vtable_offset = col.vtable_offset;
    entry.slot_count = slot_count;

    // Parse ClassHierarchyDescriptor for inheritance tree and PMD offsets.
    if (col.chd_rva != 0) {
      const auto num_bases = image.ReadU32(col.chd_rva + 8);
      const auto base_array_rva = image.ReadU32(col.chd_rva + 12);
      if (num_bases.has_value() && base_array_rva.has_value() &&
          *num_bases > 0 && *num_bases <= 64) {
        entry.base_classes.reserve(*num_bases);
        for (uint32_t b = 0; b < *num_bases; ++b) {
          const auto bcd_rva = image.ReadU32(*base_array_rva + b * 4);
          if (!bcd_rva.has_value()) {
            break;
          }
          const auto base_td_rva = image.ReadU32(*bcd_rva);
          if (!base_td_rva.has_value()) {
            continue;
          }
          const auto base_td = td_by_rva.find(*base_td_rva);
          if (base_td != td_by_rva.end()) {
            RttiBaseClass bc;
            bc.name = base_td->second.name;
            bc.num_contained_bases = image.ReadU32(*bcd_rva + 4).value_or(0);
            bc.mdisp = image.ReadI32(*bcd_rva + 8).value_or(0);
            bc.pdisp = image.ReadI32(*bcd_rva + 12).value_or(-1);
            bc.vdisp = image.ReadI32(*bcd_rva + 16).value_or(0);
            entry.base_classes.push_back(std::move(bc));
          }
        }
      }
    }

    results.push_back(std::move(entry));
  }

  std::sort(results.begin(), results.end(),
            [](const RttiVtableEntry& a, const RttiVtableEntry& b) {
              return a.vtable_rva < b.vtable_rva;
            });
  return results;
}

const RttiVtableEntry* FindVtableByRva(
    const std::vector<RttiVtableEntry>& vtables, uint32_t vtable_rva) noexcept {
  auto it = std::lower_bound(
      vtables.begin(), vtables.end(), vtable_rva,
      [](const RttiVtableEntry& entry, uint32_t addr) {
        return entry.vtable_rva < addr;
      });
  if (it != vtables.end() && it->vtable_rva == vtable_rva) {
    return &(*it);
  }
  return nullptr;
}

}  // namespace reclidra::analysis
