#include "reclidra/pe/pdata.h"

#include <algorithm>
#include <cstring>

namespace reclidra::pe {
namespace {

constexpr uint8_t kUnwFlagEhandler = 0x1;
constexpr uint8_t kUnwFlagUhandler = 0x2;
constexpr uint8_t kUnwFlagChaininfo = 0x4;

constexpr uint8_t kUwopPushNonvol = 0;
constexpr uint8_t kUwopAllocLarge = 1;
constexpr uint8_t kUwopAllocSmall = 2;
constexpr uint8_t kUwopSetFpreg = 3;
constexpr uint8_t kUwopSaveNonvol = 4;
constexpr uint8_t kUwopSaveNonvolFar = 5;
constexpr uint8_t kUwopSaveXmm128 = 8;
constexpr uint8_t kUwopSaveXmm128Far = 9;
constexpr uint8_t kUwopPushMachframe = 10;

[[nodiscard]] const char* NonvolGprName(uint8_t reg) noexcept {
  static constexpr const char* kNames[16] = {
      "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
      "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
  };
  return reg < 16 ? kNames[reg] : "?";
}

[[nodiscard]] std::optional<uint32_t> ReadChainedParentBeginRva(
    const PeImage& image, uint32_t unwind_rva) noexcept {
  if (unwind_rva == 0) {
    return std::nullopt;
  }
  // If bit 0 is set, unwind_rva points directly to a chained RUNTIME_FUNCTION.
  if ((unwind_rva & 1U) != 0) {
    return image.ReadU32(unwind_rva & ~1U);
  }
  const auto b0 = image.ReadU8(unwind_rva);
  const auto count_of_codes = image.ReadU8(unwind_rva + 2);
  if (!b0.has_value() || !count_of_codes.has_value()) {
    return std::nullopt;
  }
  const uint8_t flags = static_cast<uint8_t>((*b0 >> 3) & 0x1F);
  if ((flags & kUnwFlagChaininfo) == 0) {
    return std::nullopt;
  }
  const uint32_t aligned_codes = (static_cast<uint32_t>(*count_of_codes) + 1U) &
                                 ~1U;
  const uint32_t chained_rf_rva = unwind_rva + 4U + aligned_codes * 2U;
  return image.ReadU32(chained_rf_rva);
}

[[nodiscard]] uint32_t ResolveRootBeginRva(const PeImage& image,
                                           uint32_t begin_rva,
                                           uint32_t unwind_rva) noexcept {
  uint32_t cur_begin = begin_rva;
  uint32_t cur_unwind = unwind_rva;
  for (int depth = 0; depth < 16; ++depth) {
    if (cur_unwind == 0) {
      break;
    }
    uint32_t chained_rf_rva = 0;
    if ((cur_unwind & 1U) != 0) {
      chained_rf_rva = cur_unwind & ~1U;
    } else {
      const auto b0 = image.ReadU8(cur_unwind);
      const auto count_of_codes = image.ReadU8(cur_unwind + 2);
      if (!b0.has_value() || !count_of_codes.has_value()) {
        break;
      }
      const uint8_t flags = static_cast<uint8_t>((*b0 >> 3) & 0x1F);
      if ((flags & kUnwFlagChaininfo) == 0) {
        break;
      }
      const uint32_t aligned_codes =
          (static_cast<uint32_t>(*count_of_codes) + 1U) & ~1U;
      chained_rf_rva = cur_unwind + 4U + aligned_codes * 2U;
    }
    const auto parent_begin = image.ReadU32(chained_rf_rva);
    const auto parent_unwind = image.ReadU32(chained_rf_rva + 8U);
    if (!parent_begin.has_value() || !parent_unwind.has_value() ||
        *parent_begin == 0 || *parent_begin == cur_begin) {
      break;
    }
    cur_begin = *parent_begin;
    cur_unwind = *parent_unwind;
  }
  return cur_begin;
}

}  // namespace

std::optional<UnwindSummary> ParseUnwindInfo(const PeImage& image,
                                             uint32_t unwind_rva) {
  if (unwind_rva == 0) {
    return std::nullopt;
  }
  if ((unwind_rva & 1U) != 0) {
    UnwindSummary s;
    s.flags = kUnwFlagChaininfo;
    s.chained_parent_rva = image.ReadU32(unwind_rva & ~1U).value_or(0);
    return s;
  }

  const auto header = image.SliceAtRva(unwind_rva, 4);
  if (header.size() < 4) {
    return std::nullopt;
  }

  UnwindSummary s;
  s.version = static_cast<uint8_t>(header[0] & 0x7);
  s.flags = static_cast<uint8_t>((header[0] >> 3) & 0x1F);
  s.prolog_size = header[1];
  const uint8_t count = header[2];

  const uint32_t aligned_codes = (static_cast<uint32_t>(count) + 1U) & ~1U;
  const auto codes = image.SliceAtRva(unwind_rva + 4U, count * 2U);
  for (size_t i = 0; i < count && (i * 2 + 1) < codes.size();) {
    const uint8_t op_info = codes[i * 2 + 1];
    const uint8_t op = static_cast<uint8_t>(op_info & 0x0F);
    const uint8_t info = static_cast<uint8_t>((op_info >> 4) & 0x0F);
    switch (op) {
      case kUwopPushNonvol:
        s.stack_frame_size += 8;
        s.saved_regs.emplace_back(NonvolGprName(info));
        i += 1;
        break;
      case kUwopAllocSmall:
        s.stack_frame_size += (static_cast<uint32_t>(info) + 1U) * 8U;
        i += 1;
        break;
      case kUwopAllocLarge:
        if (info == 0 && (i + 1) * 2 + 1 < codes.size()) {
          uint16_t scaled = 0;
          std::memcpy(&scaled, codes.data() + (i + 1) * 2, 2);
          s.stack_frame_size += static_cast<uint32_t>(scaled) * 8U;
          i += 2;
        } else if (info == 1 && (i + 2) * 2 + 1 < codes.size()) {
          uint32_t full = 0;
          std::memcpy(&full, codes.data() + (i + 1) * 2, 4);
          s.stack_frame_size += full;
          i += 3;
        } else {
          i += 1;
        }
        break;
      case kUwopSetFpreg:
        i += 1;
        break;
      case kUwopSaveNonvol:
        s.saved_regs.emplace_back(NonvolGprName(info));
        i += 2;
        break;
      case kUwopSaveNonvolFar:
        s.saved_regs.emplace_back(NonvolGprName(info));
        i += 3;
        break;
      case kUwopSaveXmm128:
        s.saved_regs.push_back("xmm" + std::to_string(info));
        i += 2;
        break;
      case kUwopSaveXmm128Far:
        s.saved_regs.push_back("xmm" + std::to_string(info));
        i += 3;
        break;
      case kUwopPushMachframe:
        i += 1;
        break;
      default:
        i += 1;
        break;
    }
  }

  const uint32_t trailer_rva = unwind_rva + 4U + aligned_codes * 2U;
  if ((s.flags & kUnwFlagChaininfo) != 0) {
    s.chained_parent_rva = ReadChainedParentBeginRva(image, unwind_rva)
                               .value_or(0);
  } else if ((s.flags & (kUnwFlagEhandler | kUnwFlagUhandler)) != 0) {
    s.handler_rva = image.ReadU32(trailer_rva).value_or(0);
  }

  return s;
}

PdataTable PdataTable::Parse(const PeImage& image) {
  const DataDirectory dir = image.directory(kDirException);
  if (!dir.IsPresent()) {
    return {};
  }

  const auto bytes = image.SliceAtRva(dir.rva, dir.size);
  const size_t count = bytes.size() / 12;
  std::vector<FunctionEntry> entries;
  entries.reserve(count);

  for (size_t i = 0; i < count; ++i) {
    uint32_t raw[3]{};
    std::memcpy(raw, bytes.data() + i * 12, 12);
    if (raw[0] == 0 || raw[1] <= raw[0]) {
      continue;
    }
    const uint32_t root_rva = ResolveRootBeginRva(image, raw[0], raw[2]);
    entries.push_back(FunctionEntry{
        .begin_rva = raw[0],
        .end_rva = raw[1],
        .unwind_rva = raw[2],
        .root_rva = root_rva,
    });
  }

  return FromEntries(std::move(entries));
}

PdataTable PdataTable::FromEntries(std::vector<FunctionEntry> entries) {
  for (auto& e : entries) {
    if (e.root_rva == 0) {
      e.root_rva = e.begin_rva;
    }
  }
  std::sort(entries.begin(), entries.end(),
            [](const FunctionEntry& a, const FunctionEntry& b) {
              if (a.begin_rva != b.begin_rva) {
                return a.begin_rva < b.begin_rva;
              }
              return a.end_rva > b.end_rva;
            });

  // Deduplicate entries with identical begin_rva (keep largest span).
  auto write_it = entries.begin();
  for (auto it = entries.begin(); it != entries.end(); ++it) {
    if (write_it == entries.begin() ||
        (write_it - 1)->begin_rva != it->begin_rva) {
      if (write_it != it) {
        *write_it = *it;
      }
      ++write_it;
    }
  }
  entries.erase(write_it, entries.end());

  PdataTable table;
  table.functions_ = std::move(entries);
  return table;
}

std::optional<uint32_t> PdataTable::FindIndexContaining(
    uint32_t rva) const noexcept {
  if (functions_.empty()) {
    return std::nullopt;
  }
  auto it = std::upper_bound(
      functions_.begin(), functions_.end(), rva,
      [](uint32_t addr, const FunctionEntry& entry) {
        return addr < entry.begin_rva;
      });
  if (it == functions_.begin()) {
    return std::nullopt;
  }
  --it;
  if (it->Contains(rva)) {
    return static_cast<uint32_t>(it - functions_.begin());
  }
  return std::nullopt;
}

const FunctionEntry* PdataTable::FindContaining(uint32_t rva) const noexcept {
  const auto idx = FindIndexContaining(rva);
  if (!idx.has_value()) {
    return nullptr;
  }
  return &functions_[*idx];
}

const FunctionEntry* PdataTable::FindRootContaining(
    uint32_t rva) const noexcept {
  const FunctionEntry* entry = FindContaining(rva);
  if (entry == nullptr) {
    return nullptr;
  }
  if (entry->IsChainedChunk()) {
    if (const FunctionEntry* root = FindExact(entry->root_rva);
        root != nullptr) {
      return root;
    }
  }
  return entry;
}

std::vector<FunctionEntry> PdataTable::FindChunksForRoot(
    uint32_t root_rva) const {
  std::vector<FunctionEntry> chunks;
  for (const auto& fn : functions_) {
    if (fn.root_rva == root_rva || fn.begin_rva == root_rva) {
      chunks.push_back(fn);
    }
  }
  return chunks;
}

const FunctionEntry* PdataTable::FindExact(uint32_t begin_rva) const noexcept {
  auto it = std::lower_bound(
      functions_.begin(), functions_.end(), begin_rva,
      [](const FunctionEntry& entry, uint32_t addr) {
        return entry.begin_rva < addr;
      });
  if (it != functions_.end() && it->begin_rva == begin_rva) {
    return &(*it);
  }
  return nullptr;
}

}  // namespace reclidra::pe
