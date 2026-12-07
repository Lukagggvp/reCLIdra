#include "reclidra/analysis/call_args.h"

#include <cstdio>
#include <cstring>
#include <vector>

#include <Zydis/Zydis.h>

#include "reclidra/base/hex.h"

namespace reclidra::analysis {
namespace {

enum class ArgSlot : int {
  kNone = -1,
  kRcx = 0,
  kRdx = 1,
  kR8 = 2,
  kR9 = 3,
};

[[nodiscard]] ArgSlot ClassifyArgRegister(ZydisRegister reg) noexcept {
  switch (reg) {
    case ZYDIS_REGISTER_RCX:
    case ZYDIS_REGISTER_ECX:
    case ZYDIS_REGISTER_CX:
    case ZYDIS_REGISTER_CL:
    case ZYDIS_REGISTER_XMM0:
      return ArgSlot::kRcx;
    case ZYDIS_REGISTER_RDX:
    case ZYDIS_REGISTER_EDX:
    case ZYDIS_REGISTER_DX:
    case ZYDIS_REGISTER_DL:
    case ZYDIS_REGISTER_XMM1:
      return ArgSlot::kRdx;
    case ZYDIS_REGISTER_R8:
    case ZYDIS_REGISTER_R8D:
    case ZYDIS_REGISTER_R8W:
    case ZYDIS_REGISTER_R8B:
    case ZYDIS_REGISTER_XMM2:
      return ArgSlot::kR8;
    case ZYDIS_REGISTER_R9:
    case ZYDIS_REGISTER_R9D:
    case ZYDIS_REGISTER_R9W:
    case ZYDIS_REGISTER_R9B:
    case ZYDIS_REGISTER_XMM3:
      return ArgSlot::kR9;
    default:
      return ArgSlot::kNone;
  }
}

[[nodiscard]] std::string FormatImmediate(uint64_t val) {
  char buf[32];
  if (val <= 9) {
    std::snprintf(buf, sizeof(buf), "%llu",
                  static_cast<unsigned long long>(val));
  } else {
    std::snprintf(buf, sizeof(buf), "0x%llX",
                  static_cast<unsigned long long>(val));
  }
  return buf;
}

[[nodiscard]] std::string FormatRegName(ZydisRegister reg) {
  const char* name = ZydisRegisterGetString(reg);
  return name != nullptr ? std::string(name) : "?";
}

[[nodiscard]] std::string FormatMemExpr(const ZydisDecodedOperand& op,
                                        bool is_lea) {
  std::string out = is_lea ? "&[" : "[";
  if (op.mem.base != ZYDIS_REGISTER_NONE) {
    out.append(FormatRegName(op.mem.base));
  }
  if (op.mem.index != ZYDIS_REGISTER_NONE) {
    if (op.mem.base != ZYDIS_REGISTER_NONE) {
      out.push_back('+');
    }
    out.append(FormatRegName(op.mem.index));
    if (op.mem.scale > 1) {
      out.push_back('*');
      out.append(std::to_string(op.mem.scale));
    }
  }
  if (op.mem.disp.has_displacement && op.mem.disp.value != 0) {
    char buf[32];
    if (op.mem.disp.value < 0) {
      std::snprintf(buf, sizeof(buf), "-0x%llX",
                    static_cast<unsigned long long>(-op.mem.disp.value));
    } else {
      std::snprintf(buf, sizeof(buf), "+0x%llX",
                    static_cast<unsigned long long>(op.mem.disp.value));
    }
    out.append(buf);
  }
  out.push_back(']');
  return out;
}

struct DecodedInsn {
  uint32_t rva = 0;
  ZydisDecodedInstruction insn{};
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
};

}  // namespace

std::string CallArgsInfo::FormatCompact() const {
  std::string out;
  auto append = [&](const char* name, const std::string& val) {
    if (val.empty()) {
      return;
    }
    if (!out.empty()) {
      out.append(", ");
    }
    out.append(name);
    out.push_back('=');
    out.append(val);
  };
  append("rcx", rcx);
  append("rdx", rdx);
  append("r8", r8);
  append("r9", r9);
  return out;
}

CallArgsInfo ExtractCallArgs(const AnnotationContext& ctx, uint32_t call_rva) {
  CallArgsInfo info;
  if (ctx.image == nullptr || !ctx.image->IsExecutableRva(call_rva)) {
    return info;
  }

  // Determine synchronized decode start: prefer containing .pdata chunk start.
  uint32_t decode_start = call_rva;
  if (ctx.pdata != nullptr) {
    if (const auto* fn = ctx.pdata->FindContaining(call_rva); fn != nullptr) {
      decode_start = fn->begin_rva;
    }
  }
  if (decode_start >= call_rva) {
    return info;
  }

  // Cap huge functions to avoid excessive decoding on a single callsite.
  constexpr uint32_t kMaxDecodeSpan = 65536;
  if (call_rva - decode_start > kMaxDecodeSpan) {
    return info;
  }

  const auto code =
      ctx.image->SliceAtRva(decode_start, call_rva - decode_start);
  if (code.empty()) {
    return info;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext dctx;
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];

  // Keep a sliding ring of the last 24 instructions before `call_rva`.
  constexpr size_t kWindow = 24;
  std::vector<DecodedInsn> window;
  window.reserve(kWindow + 1);

  size_t offset = 0;
  while (offset < code.size()) {
    const ZyanStatus st = ZydisDecoderDecodeInstruction(
        &decoder, &dctx, code.data() + offset, code.size() - offset, &insn);
    if (!ZYAN_SUCCESS(st)) {
      ++offset;
      continue;
    }
    const uint32_t cur_rva = decode_start + static_cast<uint32_t>(offset);
    offset += insn.length;

    // Only decode operands when within 160 bytes of the callsite.
    if (call_rva - cur_rva <= 160) {
      if (ZYAN_SUCCESS(ZydisDecoderDecodeOperands(
              &decoder, &dctx, &insn, ops, insn.operand_count_visible))) {
        if (window.size() >= kWindow) {
          window.erase(window.begin());
        }
        DecodedInsn di;
        di.rva = cur_rva;
        di.insn = insn;
        std::memcpy(di.ops, ops, sizeof(ops));
        window.push_back(di);
      }
    }
  }

  std::string* slots[4] = {&info.rcx, &info.rdx, &info.r8, &info.r9};

  // Walk backwards through the basic block right before `call_rva`.
  for (size_t i = window.size(); i > 0; --i) {
    const auto& di = window[i - 1];
    const auto m = di.insn.mnemonic;

    // Stop at basic-block boundaries (prior call, jump, or return).
    if (m == ZYDIS_MNEMONIC_CALL || m == ZYDIS_MNEMONIC_RET ||
        di.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
        di.insn.meta.category == ZYDIS_CATEGORY_COND_BR) {
      break;
    }

    if (di.insn.operand_count_visible < 2 ||
        di.ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER) {
      continue;
    }

    const ArgSlot slot = ClassifyArgRegister(di.ops[0].reg.value);
    if (slot == ArgSlot::kNone) {
      continue;
    }
    std::string& dst = *slots[static_cast<int>(slot)];
    if (!dst.empty()) {
      continue;
    }

    const auto& src = di.ops[1];
    if (m == ZYDIS_MNEMONIC_XOR && src.type == ZYDIS_OPERAND_TYPE_REGISTER &&
        src.reg.value == di.ops[0].reg.value) {
      dst = "0";
      continue;
    }

    if (m == ZYDIS_MNEMONIC_LEA && src.type == ZYDIS_OPERAND_TYPE_MEMORY) {
      if (src.mem.base == ZYDIS_REGISTER_RIP) {
        ZyanU64 target_va = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                &di.insn, &src, ctx.image->image_base() + di.rva,
                &target_va))) {
          if (const auto target_rva = ctx.image->VaToRva(target_va);
              target_rva.has_value()) {
            dst = AnnotateTargetRva(ctx, *target_rva);
            continue;
          }
        }
      }
      dst = FormatMemExpr(src, /*is_lea=*/true);
      continue;
    }

    if (m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_MOVZX ||
        m == ZYDIS_MNEMONIC_MOVSX || m == ZYDIS_MNEMONIC_MOVSXD ||
        m == ZYDIS_MNEMONIC_MOVSS || m == ZYDIS_MNEMONIC_MOVSD) {
      if (src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        dst = FormatImmediate(src.imm.value.u);
      } else if (src.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        dst = FormatRegName(src.reg.value);
      } else if (src.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        if (src.mem.base == ZYDIS_REGISTER_RIP) {
          ZyanU64 target_va = 0;
          if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                  &di.insn, &src, ctx.image->image_base() + di.rva,
                  &target_va))) {
            if (const auto target_rva = ctx.image->VaToRva(target_va);
                target_rva.has_value()) {
              dst = "[" + AnnotateTargetRva(ctx, *target_rva) + "]";
              continue;
            }
          }
        }
        dst = FormatMemExpr(src, /*is_lea=*/false);
      }
    }
  }

  return info;
}

}  // namespace reclidra::analysis
