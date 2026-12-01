#include "reclidra/pe/pe_image.h"

#include <algorithm>
#include <cstring>

namespace reclidra::pe {
namespace {

constexpr uint16_t kDosMagic = 0x5A4DU;          // "MZ"
constexpr uint32_t kPeSignature = 0x00004550U;   // "PE\0\0"
constexpr uint16_t kPe32PlusMagic = 0x020BU;     // PE32+ (64-bit)
constexpr uint16_t kMachineAmd64 = 0x8664U;

template <typename T>
[[nodiscard]] std::optional<T> ReadLe(std::span<const uint8_t> data,
                                      size_t offset) noexcept {
  if (offset > data.size() || sizeof(T) > data.size() - offset) {
    return std::nullopt;
  }
  T value{};
  std::memcpy(&value, data.data() + offset, sizeof(T));
  return value;
}

}  // namespace

std::string SectionHeader::PermissionsString() const {
  std::string perms;
  perms.push_back(IsReadable() ? 'R' : '-');
  perms.push_back(IsWritable() ? 'W' : '-');
  perms.push_back(IsExecutable() ? 'X' : '-');
  return perms;
}

std::optional<PeImage> PeImage::Parse(std::span<const uint8_t> raw_bytes,
                                      std::string* error_out) {
  auto fail = [&](std::string msg) -> std::optional<PeImage> {
    if (error_out != nullptr) {
      *error_out = std::move(msg);
    }
    return std::nullopt;
  };

  if (raw_bytes.size() < 0x40) {
    return fail("File is too small to be a valid PE image.");
  }
  const auto mz = ReadLe<uint16_t>(raw_bytes, 0);
  if (!mz.has_value() || *mz != kDosMagic) {
    return fail("Missing MZ DOS header signature.");
  }

  const auto e_lfanew = ReadLe<uint32_t>(raw_bytes, 0x3C);
  if (!e_lfanew.has_value()) {
    return fail("Failed to read e_lfanew.");
  }
  const size_t nt_off = *e_lfanew;
  const auto pe_sig = ReadLe<uint32_t>(raw_bytes, nt_off);
  if (!pe_sig.has_value() || *pe_sig != kPeSignature) {
    return fail("Missing PE\\0\\0 signature.");
  }

  const size_t file_hdr_off = nt_off + 4;
  const auto machine = ReadLe<uint16_t>(raw_bytes, file_hdr_off + 0);
  const auto num_sections = ReadLe<uint16_t>(raw_bytes, file_hdr_off + 2);
  const auto timestamp = ReadLe<uint32_t>(raw_bytes, file_hdr_off + 4);
  const auto opt_hdr_size = ReadLe<uint16_t>(raw_bytes, file_hdr_off + 16);
  if (!machine || !num_sections || !timestamp || !opt_hdr_size) {
    return fail("Truncated COFF FileHeader.");
  }
  if (*machine != kMachineAmd64) {
    return fail("Unsupported PE architecture (only x64/AMD64 is supported).");
  }

  const size_t opt_off = file_hdr_off + 20;
  if (*opt_hdr_size < 112 || opt_off + *opt_hdr_size > raw_bytes.size()) {
    return fail("Invalid or truncated OptionalHeader.");
  }

  const auto opt_magic = ReadLe<uint16_t>(raw_bytes, opt_off);
  if (!opt_magic || *opt_magic != kPe32PlusMagic) {
    return fail("Expected PE32+ (64-bit) OptionalHeader.");
  }

  PeImage image;
  image.raw_ = raw_bytes;
  image.machine_ = *machine;
  image.time_date_stamp_ = *timestamp;
  image.entry_point_rva_ = ReadLe<uint32_t>(raw_bytes, opt_off + 16).value_or(0);
  image.image_base_ = ReadLe<uint64_t>(raw_bytes, opt_off + 24).value_or(0);
  image.size_of_image_ = ReadLe<uint32_t>(raw_bytes, opt_off + 56).value_or(0);
  image.size_of_headers_ =
      ReadLe<uint32_t>(raw_bytes, opt_off + 60).value_or(0);
  image.subsystem_ = ReadLe<uint16_t>(raw_bytes, opt_off + 68).value_or(0);

  const uint32_t num_rva_and_sizes =
      ReadLe<uint32_t>(raw_bytes, opt_off + 108).value_or(0);
  const size_t dir_count =
      std::min<size_t>(num_rva_and_sizes, kNumDataDirectories);
  for (size_t i = 0; i < dir_count; ++i) {
    const size_t entry_off = opt_off + 112 + i * 8;
    if (entry_off + 8 > opt_off + *opt_hdr_size) {
      break;
    }
    image.directories_[i].rva =
        ReadLe<uint32_t>(raw_bytes, entry_off).value_or(0);
    image.directories_[i].size =
        ReadLe<uint32_t>(raw_bytes, entry_off + 4).value_or(0);
  }

  const size_t sec_table_off = opt_off + *opt_hdr_size;
  image.sections_.reserve(*num_sections);
  for (uint16_t i = 0; i < *num_sections; ++i) {
    const size_t off = sec_table_off + static_cast<size_t>(i) * 40;
    if (off + 40 > raw_bytes.size()) {
      return fail("Truncated SectionHeader table.");
    }
    SectionHeader sec;
    size_t name_len = 0;
    while (name_len < 8 && raw_bytes[off + name_len] != 0) {
      ++name_len;
    }
    sec.name.assign(reinterpret_cast<const char*>(raw_bytes.data() + off),
                    name_len);
    sec.virtual_size = ReadLe<uint32_t>(raw_bytes, off + 8).value_or(0);
    sec.virtual_address = ReadLe<uint32_t>(raw_bytes, off + 12).value_or(0);
    sec.raw_size = ReadLe<uint32_t>(raw_bytes, off + 16).value_or(0);
    sec.raw_offset = ReadLe<uint32_t>(raw_bytes, off + 20).value_or(0);
    sec.characteristics = ReadLe<uint32_t>(raw_bytes, off + 36).value_or(0);
    image.sections_.push_back(std::move(sec));
  }

  return image;
}

std::optional<size_t> PeImage::RvaToFileOffset(uint32_t rva) const noexcept {
  if (rva < size_of_headers_ && rva < raw_.size()) {
    return static_cast<size_t>(rva);
  }
  for (const auto& sec : sections_) {
    if (sec.ContainsRva(rva)) {
      const uint32_t delta = rva - sec.virtual_address;
      if (delta >= sec.raw_size) {
        return std::nullopt;
      }
      const size_t file_off =
          static_cast<size_t>(sec.raw_offset) + static_cast<size_t>(delta);
      if (file_off >= raw_.size()) {
        return std::nullopt;
      }
      return file_off;
    }
  }
  return std::nullopt;
}

std::optional<uint32_t> PeImage::FileOffsetToRva(
    size_t file_offset) const noexcept {
  if (file_offset < size_of_headers_) {
    return static_cast<uint32_t>(file_offset);
  }
  for (const auto& sec : sections_) {
    if (file_offset >= sec.raw_offset &&
        (file_offset - sec.raw_offset) < sec.raw_size) {
      return sec.virtual_address +
             static_cast<uint32_t>(file_offset - sec.raw_offset);
    }
  }
  return std::nullopt;
}

const SectionHeader* PeImage::FindSection(
    std::string_view name) const noexcept {
  for (const auto& sec : sections_) {
    if (sec.name == name) {
      return &sec;
    }
  }
  return nullptr;
}

const SectionHeader* PeImage::FindSectionByRva(uint32_t rva) const noexcept {
  for (const auto& sec : sections_) {
    if (sec.ContainsRva(rva)) {
      return &sec;
    }
  }
  return nullptr;
}

std::span<const uint8_t> PeImage::SectionBytes(
    const SectionHeader& section) const noexcept {
  if (section.raw_offset >= raw_.size() || section.raw_size == 0) {
    return {};
  }
  const size_t avail = raw_.size() - section.raw_offset;
  const size_t len = std::min<size_t>(section.raw_size, avail);
  return raw_.subspan(section.raw_offset, len);
}

std::span<const uint8_t> PeImage::SliceAtRva(uint32_t rva,
                                             size_t max_len) const noexcept {
  if (max_len == 0) {
    return {};
  }
  const auto* sec = FindSectionByRva(rva);
  if (sec != nullptr) {
    const uint32_t delta = rva - sec->virtual_address;
    if (delta >= sec->raw_size) {
      return {};
    }
    const size_t file_off =
        static_cast<size_t>(sec->raw_offset) + static_cast<size_t>(delta);
    if (file_off >= raw_.size()) {
      return {};
    }
    const size_t sec_avail = sec->raw_size - delta;
    const size_t file_avail = raw_.size() - file_off;
    const size_t len = std::min({max_len, sec_avail, file_avail});
    return raw_.subspan(file_off, len);
  }
  if (rva < size_of_headers_ && rva < raw_.size()) {
    const size_t avail = std::min<size_t>(size_of_headers_ - rva,
                                          raw_.size() - rva);
    return raw_.subspan(rva, std::min(max_len, avail));
  }
  return {};
}

std::optional<uint8_t> PeImage::ReadU8(uint32_t rva) const noexcept {
  const auto s = SliceAtRva(rva, 1);
  if (s.size() < 1) {
    return std::nullopt;
  }
  return s[0];
}

std::optional<uint16_t> PeImage::ReadU16(uint32_t rva) const noexcept {
  const auto s = SliceAtRva(rva, 2);
  if (s.size() < 2) {
    return std::nullopt;
  }
  return ReadLe<uint16_t>(s, 0);
}

std::optional<uint32_t> PeImage::ReadU32(uint32_t rva) const noexcept {
  const auto s = SliceAtRva(rva, 4);
  if (s.size() < 4) {
    return std::nullopt;
  }
  return ReadLe<uint32_t>(s, 0);
}

std::optional<int32_t> PeImage::ReadI32(uint32_t rva) const noexcept {
  const auto s = SliceAtRva(rva, 4);
  if (s.size() < 4) {
    return std::nullopt;
  }
  return ReadLe<int32_t>(s, 0);
}

std::optional<uint64_t> PeImage::ReadU64(uint32_t rva) const noexcept {
  const auto s = SliceAtRva(rva, 8);
  if (s.size() < 8) {
    return std::nullopt;
  }
  return ReadLe<uint64_t>(s, 0);
}

std::optional<std::string> PeImage::ReadCString(uint32_t rva,
                                                size_t max_len) const {
  const auto s = SliceAtRva(rva, max_len);
  if (s.empty()) {
    return std::nullopt;
  }
  size_t len = 0;
  while (len < s.size() && s[len] != 0) {
    ++len;
  }
  return std::string(reinterpret_cast<const char*>(s.data()), len);
}

bool PeImage::IsExecutableRva(uint32_t rva) const noexcept {
  const auto* sec = FindSectionByRva(rva);
  return sec != nullptr && sec->IsExecutable();
}

bool PeImage::IsValidRva(uint32_t rva) const noexcept {
  return FindSectionByRva(rva) != nullptr;
}

std::optional<uint32_t> PeImage::VaToRva(uint64_t va) const noexcept {
  if (va < image_base_) {
    return std::nullopt;
  }
  const uint64_t delta = va - image_base_;
  if (delta >= size_of_image_) {
    return std::nullopt;
  }
  return static_cast<uint32_t>(delta);
}

}  // namespace reclidra::pe
