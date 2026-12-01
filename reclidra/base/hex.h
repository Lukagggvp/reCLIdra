#ifndef RECLIDRA_BASE_HEX_H_
#define RECLIDRA_BASE_HEX_H_

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace reclidra::base {

// Parses an unsigned 64-bit hex integer (optional 0x/0X prefix, optional '_').
[[nodiscard]] std::optional<uint64_t> ParseHexU64(std::string_view text);

// Parses an unsigned 64-bit integer (0x/0X hex or decimal).
[[nodiscard]] std::optional<uint64_t> ParseU64(std::string_view text);

// Parses either an RVA (< image_base) or a full VA (>= image_base) into an RVA.
[[nodiscard]] std::optional<uint32_t> ParseRva(std::string_view text,
                                               uint64_t image_base);

// Formats a 32-bit RVA as "0x0012AB00".
[[nodiscard]] std::string FormatRva(uint32_t rva);

// Formats a 64-bit VA as "0x14012AB00".
[[nodiscard]] std::string FormatVa(uint64_t va);

// Formats bytes as space-separated uppercase hex pairs ("48 89 5C 24").
[[nodiscard]] std::string FormatHexBytes(std::span<const uint8_t> bytes);

// Formats a classic 16-byte-per-line hex + ASCII dump starting at base_rva.
[[nodiscard]] std::string FormatHexDump(std::span<const uint8_t> bytes,
                                        uint32_t base_rva);

}  // namespace reclidra::base

#endif  // RECLIDRA_BASE_HEX_H_
