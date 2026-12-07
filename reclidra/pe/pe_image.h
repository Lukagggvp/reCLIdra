#ifndef RECLIDRA_PE_PE_IMAGE_H_
#define RECLIDRA_PE_PE_IMAGE_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace reclidra::pe {

// Standard PE data directory indices.
inline constexpr size_t kDirExport = 0;
inline constexpr size_t kDirImport = 1;
inline constexpr size_t kDirException = 3;
inline constexpr size_t kDirBaseReloc = 5;
inline constexpr size_t kDirDebug = 6;
inline constexpr size_t kNumDataDirectories = 16;

// Section characteristic flags.
inline constexpr uint32_t kSectionMemExecute = 0x20000000U;
inline constexpr uint32_t kSectionMemRead = 0x40000000U;
inline constexpr uint32_t kSectionMemWrite = 0x80000000U;
inline constexpr uint32_t kSectionCntCode = 0x00000020U;

struct DataDirectory {
  uint32_t rva = 0;
  uint32_t size = 0;

  [[nodiscard]] constexpr bool IsPresent() const noexcept {
    return rva != 0 && size != 0;
  }
};

struct SectionHeader {
  std::string name;
  uint32_t virtual_address = 0;
  uint32_t virtual_size = 0;
  uint32_t raw_offset = 0;
  uint32_t raw_size = 0;
  uint32_t characteristics = 0;

  [[nodiscard]] constexpr uint32_t MappedSize() const noexcept {
    return virtual_size != 0 ? virtual_size : raw_size;
  }

  [[nodiscard]] constexpr bool ContainsRva(uint32_t rva) const noexcept {
    return rva >= virtual_address &&
           (rva - virtual_address) < MappedSize();
  }

  [[nodiscard]] constexpr bool IsExecutable() const noexcept {
    return (characteristics & (kSectionMemExecute | kSectionCntCode)) != 0;
  }

  [[nodiscard]] constexpr bool IsReadable() const noexcept {
    return (characteristics & kSectionMemRead) != 0;
  }

  [[nodiscard]] constexpr bool IsWritable() const noexcept {
    return (characteristics & kSectionMemWrite) != 0;
  }

  [[nodiscard]] std::string PermissionsString() const;
};

// Offline PE64 image view backed by a raw file byte span.
class PeImage {
 public:
  // Parses PE64 headers from `raw_bytes`. The caller must keep `raw_bytes`
  // alive for the lifetime of the returned PeImage.
  [[nodiscard]] static std::optional<PeImage> Parse(
      std::span<const uint8_t> raw_bytes, std::string* error_out = nullptr);

  [[nodiscard]] std::span<const uint8_t> raw_bytes() const noexcept {
    return raw_;
  }
  [[nodiscard]] uint16_t machine() const noexcept { return machine_; }
  [[nodiscard]] uint16_t subsystem() const noexcept { return subsystem_; }
  [[nodiscard]] uint32_t time_date_stamp() const noexcept {
    return time_date_stamp_;
  }
  [[nodiscard]] uint32_t size_of_image() const noexcept {
    return size_of_image_;
  }
  [[nodiscard]] uint32_t entry_point_rva() const noexcept {
    return entry_point_rva_;
  }
  [[nodiscard]] uint64_t image_base() const noexcept { return image_base_; }
  [[nodiscard]] const std::vector<SectionHeader>& sections() const noexcept {
    return sections_;
  }
  [[nodiscard]] DataDirectory directory(size_t index) const noexcept {
    return index < directories_.size() ? directories_[index] : DataDirectory{};
  }

  // Translates an RVA into a file offset inside `raw_bytes()`.
  [[nodiscard]] std::optional<size_t> RvaToFileOffset(
      uint32_t rva) const noexcept;

  // Translates a file offset into an RVA.
  [[nodiscard]] std::optional<uint32_t> FileOffsetToRva(
      size_t file_offset) const noexcept;

  // Finds a section by exact name (e.g. ".text", ".rdata").
  [[nodiscard]] const SectionHeader* FindSection(
      std::string_view name) const noexcept;

  // Finds the section containing `rva`.
  [[nodiscard]] const SectionHeader* FindSectionByRva(
      uint32_t rva) const noexcept;

  // Returns a view of the raw initialized bytes of `section`.
  [[nodiscard]] std::span<const uint8_t> SectionBytes(
      const SectionHeader& section) const noexcept;

  // Returns up to `max_len` raw bytes starting at `rva` within its section.
  [[nodiscard]] std::span<const uint8_t> SliceAtRva(
      uint32_t rva, size_t max_len) const noexcept;

  [[nodiscard]] std::optional<uint8_t> ReadU8(uint32_t rva) const noexcept;
  [[nodiscard]] std::optional<uint16_t> ReadU16(uint32_t rva) const noexcept;
  [[nodiscard]] std::optional<uint32_t> ReadU32(uint32_t rva) const noexcept;
  [[nodiscard]] std::optional<int32_t> ReadI32(uint32_t rva) const noexcept;
  [[nodiscard]] std::optional<uint64_t> ReadU64(uint32_t rva) const noexcept;

  [[nodiscard]] std::optional<std::string> ReadCString(
      uint32_t rva, size_t max_len = 512) const;

  [[nodiscard]] bool IsExecutableRva(uint32_t rva) const noexcept;
  [[nodiscard]] bool IsValidRva(uint32_t rva) const noexcept;

  // Converts an absolute VA to an RVA if it falls within [image_base,
  // image_base + size_of_image).
  [[nodiscard]] std::optional<uint32_t> VaToRva(uint64_t va) const noexcept;

 private:
  std::span<const uint8_t> raw_;
  uint16_t machine_ = 0;
  uint16_t subsystem_ = 0;
  uint32_t time_date_stamp_ = 0;
  uint32_t size_of_image_ = 0;
  uint32_t entry_point_rva_ = 0;
  uint32_t size_of_headers_ = 0;
  uint64_t image_base_ = 0;
  std::array<DataDirectory, kNumDataDirectories> directories_{};
  std::vector<SectionHeader> sections_;
};

}  // namespace reclidra::pe

#endif  // RECLIDRA_PE_PE_IMAGE_H_
