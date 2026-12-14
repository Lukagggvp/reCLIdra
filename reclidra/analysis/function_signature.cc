#include "reclidra/analysis/function_signature.h"

#include <algorithm>
#include <cstdio>
#include <map>
#include <unordered_set>

#include <Zydis/Zydis.h>

#include "reclidra/analysis/call_args.h"
#include "reclidra/base/hex.h"

namespace reclidra::analysis {
namespace {

struct IntRegInfo {
  int slot = -1;       // 0=rcx, 1=rdx, 2=r8, 3=r9
  uint32_t bits = 0;   // 8, 16, 32, 64
  const char* name = "";
};

[[nodiscard]] IntRegInfo ClassifyIntArgReg(ZydisRegister reg) noexcept {
  switch (reg) {
    case ZYDIS_REGISTER_RCX:
      return {0, 64, "rcx"};
    case ZYDIS_REGISTER_ECX:
      return {0, 32, "ecx"};
    case ZYDIS_REGISTER_CX:
      return {0, 16, "cx"};
    case ZYDIS_REGISTER_CL:
      return {0, 8, "cl"};
    case ZYDIS_REGISTER_CH:
      return {0, 8, "ch"};
    case ZYDIS_REGISTER_RDX:
      return {1, 64, "rdx"};
    case ZYDIS_REGISTER_EDX:
      return {1, 32, "edx"};
    case ZYDIS_REGISTER_DX:
      return {1, 16, "dx"};
    case ZYDIS_REGISTER_DL:
      return {1, 8, "dl"};
    case ZYDIS_REGISTER_DH:
      return {1, 8, "dh"};
    case ZYDIS_REGISTER_R8:
      return {2, 64, "r8"};
    case ZYDIS_REGISTER_R8D:
      return {2, 32, "r8d"};
    case ZYDIS_REGISTER_R8W:
      return {2, 16, "r8w"};
    case ZYDIS_REGISTER_R8B:
      return {2, 8, "r8b"};
    case ZYDIS_REGISTER_R9:
      return {3, 64, "r9"};
    case ZYDIS_REGISTER_R9D:
      return {3, 32, "r9d"};
    case ZYDIS_REGISTER_R9W:
      return {3, 16, "r9w"};
    case ZYDIS_REGISTER_R9B:
      return {3, 8, "r9b"};
    default:
      return {};
  }
}

[[nodiscard]] int ClassifyXmmArgReg(ZydisRegister reg) noexcept {
  switch (reg) {
    case ZYDIS_REGISTER_XMM0:
      return 0;
    case ZYDIS_REGISTER_XMM1:
      return 1;
    case ZYDIS_REGISTER_XMM2:
      return 2;
    case ZYDIS_REGISTER_XMM3:
      return 3;
    default:
      return -1;
  }
}

[[nodiscard]] const char* CanonicalIntRegName(int slot) noexcept {
  switch (slot) {
    case 0:
      return "rcx";
    case 1:
      return "rdx";
    case 2:
      return "r8";
    case 3:
      return "r9";
    default:
      return "?";
  }
}

[[nodiscard]] const char* CanonicalXmmRegName(int slot) noexcept {
  switch (slot) {
    case 0:
      return "xmm0";
    case 1:
      return "xmm1";
    case 2:
      return "xmm2";
    case 3:
      return "xmm3";
    default:
      return "?";
  }
}

[[nodiscard]] bool IsSelfZeroing(
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand* operands) noexcept {
  if (insn.operand_count_visible < 2) {
    return false;
  }
  const bool zero_op =
      insn.mnemonic == ZYDIS_MNEMONIC_XOR ||
      insn.mnemonic == ZYDIS_MNEMONIC_SUB ||
      insn.mnemonic == ZYDIS_MNEMONIC_PXOR ||
      insn.mnemonic == ZYDIS_MNEMONIC_XORPS ||
      insn.mnemonic == ZYDIS_MNEMONIC_XORPD ||
      insn.mnemonic == ZYDIS_MNEMONIC_VPXOR ||
      insn.mnemonic == ZYDIS_MNEMONIC_VXORPS ||
      insn.mnemonic == ZYDIS_MNEMONIC_VXORPD;
  if (!zero_op) {
    return false;
  }
  if (operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      operands[0].reg.value == operands[1].reg.value) {
    return true;
  }
  return false;
}

[[nodiscard]] uint32_t InferXmmScalarBits(
    const ZydisDecodedInstruction& insn) noexcept {
  switch (insn.mnemonic) {
    case ZYDIS_MNEMONIC_MOVSS:
    case ZYDIS_MNEMONIC_ADDSS:
    case ZYDIS_MNEMONIC_SUBSS:
    case ZYDIS_MNEMONIC_MULSS:
    case ZYDIS_MNEMONIC_DIVSS:
    case ZYDIS_MNEMONIC_COMISS:
    case ZYDIS_MNEMONIC_UCOMISS:
    case ZYDIS_MNEMONIC_CVTSS2SD:
    case ZYDIS_MNEMONIC_CVTSS2SI:
    case ZYDIS_MNEMONIC_CVTTSS2SI:
    case ZYDIS_MNEMONIC_CVTSI2SS:
    case ZYDIS_MNEMONIC_MINSS:
    case ZYDIS_MNEMONIC_MAXSS:
    case ZYDIS_MNEMONIC_SQRTSS:
      return 32;
    case ZYDIS_MNEMONIC_MOVSD:
    case ZYDIS_MNEMONIC_ADDSD:
    case ZYDIS_MNEMONIC_SUBSD:
    case ZYDIS_MNEMONIC_MULSD:
    case ZYDIS_MNEMONIC_DIVSD:
    case ZYDIS_MNEMONIC_COMISD:
    case ZYDIS_MNEMONIC_UCOMISD:
    case ZYDIS_MNEMONIC_CVTSD2SS:
    case ZYDIS_MNEMONIC_CVTSD2SI:
    case ZYDIS_MNEMONIC_CVTTSD2SI:
    case ZYDIS_MNEMONIC_CVTSI2SD:
    case ZYDIS_MNEMONIC_MINSD:
    case ZYDIS_MNEMONIC_MAXSD:
    case ZYDIS_MNEMONIC_SQRTSD:
      return 64;
    default:
      return 128;
  }
}

[[nodiscard]] std::string InferArgTypeName(uint32_t width_bits, bool is_float,
                                           bool is_pointer) {
  if (is_float) {
    if (width_bits == 32) return "float";
    if (width_bits == 64) return "double";
    return "__m128";
  }
  if (is_pointer && width_bits == 64) {
    return "void*";
  }
  switch (width_bits) {
    case 8:
      return "uint8_t / bool";
    case 16:
      return "uint16_t";
    case 32:
      return "uint32_t";
    case 64:
      return "uint64_t / ptr";
    default:
      return "uint64_t";
  }
}

[[nodiscard]] std::string CompactTypeForSignature(const FunctionArgInfo& arg) {
  if (arg.is_float) {
    if (arg.width_bits == 32) return "float";
    if (arg.width_bits == 64) return "double";
    return "__m128";
  }
  if (arg.is_pointer && arg.width_bits == 64) {
    return "void*";
  }
  switch (arg.width_bits) {
    case 8:
      return "uint8_t";
    case 16:
      return "uint16_t";
    case 32:
      return "uint32_t";
    case 64:
      return "uint64_t";
    default:
      return "uint64_t";
  }
}

struct DecodedStep {
  uint32_t rva = 0;
  ZydisDecodedInstruction insn{};
  ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
};

[[nodiscard]] std::vector<DecodedStep> DecodeRangeSteps(
    const pe::PeImage& image, uint32_t begin_rva, uint32_t end_rva,
    size_t max_insns) {
  std::vector<DecodedStep> steps;
  if (end_rva <= begin_rva) {
    return steps;
  }
  const auto code = image.SliceAtRva(begin_rva, end_rva - begin_rva);
  if (code.empty()) {
    return steps;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext dctx;

  size_t off = 0;
  while (off < code.size() && steps.size() < max_insns) {
    DecodedStep step;
    step.rva = begin_rva + static_cast<uint32_t>(off);
    const ZyanStatus st = ZydisDecoderDecodeInstruction(
        &decoder, &dctx, code.data() + off, code.size() - off, &step.insn);
    if (!ZYAN_SUCCESS(st)) {
      break;
    }
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(
            &decoder, &dctx, &step.insn, step.operands,
            step.insn.operand_count_visible))) {
      off += step.insn.length;
      continue;
    }
    off += step.insn.length;
    steps.push_back(step);
  }
  return steps;
}

[[nodiscard]] std::optional<uint32_t> CalcBranchTargetRva(
    const pe::PeImage& image, const DecodedStep& step) {
  for (ZyanU8 i = 0; i < step.insn.operand_count_visible; ++i) {
    const auto& op = step.operands[i];
    if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
      ZyanU64 target_va = 0;
      if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
              &step.insn, &op, image.image_base() + step.rva, &target_va))) {
        return image.VaToRva(target_va);
      }
    }
  }
  return std::nullopt;
}

[[nodiscard]] bool IsEpilogueRegPreserve(
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand* operands) noexcept {
  if (insn.mnemonic == ZYDIS_MNEMONIC_POP ||
      insn.mnemonic == ZYDIS_MNEMONIC_NOP ||
      insn.mnemonic == ZYDIS_MNEMONIC_LEAVE) {
    return true;
  }
  if ((insn.mnemonic == ZYDIS_MNEMONIC_ADD ||
       insn.mnemonic == ZYDIS_MNEMONIC_LEA) &&
      insn.operand_count_visible >= 1 &&
      operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      operands[0].reg.value == ZYDIS_REGISTER_RSP) {
    return true;
  }
  if (insn.mnemonic == ZYDIS_MNEMONIC_MOV &&
      insn.operand_count_visible >= 2 &&
      operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
      (operands[1].mem.base == ZYDIS_REGISTER_RSP ||
       operands[1].mem.base == ZYDIS_REGISTER_RBP)) {
    const ZydisRegister dst = operands[0].reg.value;
    if (dst != ZYDIS_REGISTER_RAX && dst != ZYDIS_REGISTER_EAX &&
        dst != ZYDIS_REGISTER_AX && dst != ZYDIS_REGISTER_AL &&
        dst != ZYDIS_REGISTER_XMM0) {
      return true;
    }
  }
  return false;
}

}  // namespace

FunctionSignature AnalyzeFunctionSignature(
    const AnnotationContext& ctx, const std::vector<XrefRecord>& xrefs,
    uint32_t rva) {
  FunctionSignature out;
  out.ret.reg = "void";
  out.ret.inferred_type = "void";
  out.ret.evidence = "no return register write observed before ret";

  if (ctx.image == nullptr) {
    return out;
  }

  // 1. Resolve function bounds and chunks.
  std::vector<pe::FunctionEntry> chunks;
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(rva);
        root != nullptr) {
      out.begin_rva = root->begin_rva;
      out.end_rva = root->end_rva;
      out.safetyhook.has_pdata = true;
      chunks = ctx.pdata->FindChunksForRoot(root->begin_rva);
      if (chunks.empty()) {
        chunks.push_back(*root);
      }
    }
  }
  if (!out.safetyhook.has_pdata) {
    out.begin_rva = rva;
    out.end_rva = EstimateLeafFunctionEnd(*ctx.image, rva);
    if (out.end_rva < out.begin_rva) {
      out.end_rva = out.begin_rva;
    }
    chunks.push_back(pe::FunctionEntry{
        .begin_rva = out.begin_rva,
        .end_rva = out.end_rva,
    });
    out.safetyhook.warnings.push_back("no .pdata entry (leaf or unregistered)");
  }

  out.safetyhook.chunk_count = static_cast<uint32_t>(chunks.size());
  out.safetyhook.function_size =
      out.end_rva > out.begin_rva ? (out.end_rva - out.begin_rva) : 0U;

  auto is_in_function = [&](uint32_t addr) {
    for (const auto& ch : chunks) {
      if (addr >= ch.begin_rva && addr < ch.end_rva) {
        return true;
      }
    }
    return false;
  };

  // Decode the primary chunk (up to 512 instructions for prologue + ABI).
  const auto entry_steps =
      DecodeRangeSteps(*ctx.image, chunks[0].begin_rva, chunks[0].end_rva, 512);

  // 2. SafetyHook 14-byte prologue safety analysis & thunk detection.
  {
    std::unordered_set<uint32_t> internal_targets;
    for (const auto& st : entry_steps) {
      if (st.insn.meta.category == ZYDIS_CATEGORY_COND_BR ||
          st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
        if (const auto target = CalcBranchTargetRva(*ctx.image, st);
            target.has_value() && is_in_function(*target)) {
          internal_targets.insert(*target);
        }
      }
    }

    bool blocker = false;
    if (out.safetyhook.function_size < 14) {
      blocker = true;
      out.safetyhook.warnings.push_back(
          "function size (" + std::to_string(out.safetyhook.function_size) +
          "B) is smaller than 14 bytes");
    }

    uint32_t covered = 0;
    for (const auto& st : entry_steps) {
      const uint32_t rel_off = st.rva - out.begin_rva;
      if (rel_off >= 14) {
        break;
      }
      covered = rel_off + st.insn.length;

      if (rel_off > 0 && internal_targets.count(st.rva) > 0) {
        blocker = true;
        char msg[96];
        std::snprintf(msg, sizeof(msg),
                      "internal branch target lands inside prologue at +0x%X",
                      rel_off);
        out.safetyhook.warnings.emplace_back(msg);
      }

      if (st.insn.meta.category == ZYDIS_CATEGORY_RET ||
          st.insn.mnemonic == ZYDIS_MNEMONIC_INT3 ||
          st.insn.mnemonic == ZYDIS_MNEMONIC_UD2) {
        blocker = true;
        char msg[96];
        std::snprintf(msg, sizeof(msg), "early %s at +0x%X (inside first 14B)",
                      ZydisMnemonicGetString(st.insn.mnemonic), rel_off);
        out.safetyhook.warnings.emplace_back(msg);
      } else if (st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
                 st.insn.meta.category == ZYDIS_CATEGORY_COND_BR) {
        blocker = true;
        out.safetyhook.has_rip_relative_in_14b = true;
        char msg[128];
        std::snprintf(msg, sizeof(msg),
                      "early branch (%s) at +0x%X (inside first 14B)",
                      ZydisMnemonicGetString(st.insn.mnemonic), rel_off);
        out.safetyhook.warnings.emplace_back(msg);
      } else if ((st.insn.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0) {
        out.safetyhook.has_rip_relative_in_14b = true;
      }
    }

    out.safetyhook.prologue_decoded_bytes = covered;
    if (covered < 14 && !blocker) {
      blocker = true;
      out.safetyhook.warnings.push_back(
          "decoded prologue bytes (" + std::to_string(covered) +
          "B) < 14 bytes");
    }

    // Thunk wrapper detector (< 32B or <= 8 insns with an external tail jmp).
    if (out.safetyhook.function_size < 32 || entry_steps.size() <= 8) {
      for (const auto& st : entry_steps) {
        if (st.insn.mnemonic == ZYDIS_MNEMONIC_JMP) {
          if (const auto target = CalcBranchTargetRva(*ctx.image, st);
              target.has_value() && !is_in_function(*target)) {
            out.safetyhook.is_thunk = true;
            out.safetyhook.thunk_to = *target;
            out.safetyhook.warnings.push_back("thunk wrapper -> " +
                                              base::FormatRva(*target));
            break;
          }
        }
      }
    }

    out.safetyhook.safe_14b_inline = !blocker && !out.safetyhook.is_thunk;
  }

  // 3. Microsoft x64 input argument recovery (entry prefix up to first CALL).
  struct SlotState {
    bool read = false;
    bool written = false;
    bool is_float = false;
    bool is_pointer = false;
    uint32_t width_bits = 0;
    std::string reg_name;
  };
  SlotState int_slots[4];
  SlotState xmm_slots[4];

  struct StackArgState {
    uint32_t width_bits = 0;
    bool is_float = false;
  };
  std::map<uint32_t, StackArgState> stack_args;

  int64_t rsp_delta = 0;
  bool rsp_valid = true;
  bool volatile_clobbered = false;
  const size_t arg_scan_limit = std::min<size_t>(entry_steps.size(), 64);

  for (size_t idx = 0; idx < arg_scan_limit; ++idx) {
    const auto& st = entry_steps[idx];
    const bool self_zero = IsSelfZeroing(st.insn, st.operands);

    // Track RSP adjustments in the straight-line prologue.
    if (rsp_valid) {
      if (st.insn.mnemonic == ZYDIS_MNEMONIC_PUSH) {
        rsp_delta += 8;
      } else if (st.insn.mnemonic == ZYDIS_MNEMONIC_POP) {
        rsp_delta -= 8;
      } else if (st.insn.mnemonic == ZYDIS_MNEMONIC_SUB &&
                 st.insn.operand_count_visible >= 2 &&
                 st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                 st.operands[0].reg.value == ZYDIS_REGISTER_RSP &&
                 st.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        rsp_delta += static_cast<int64_t>(st.operands[1].imm.value.s);
      } else if (st.insn.mnemonic == ZYDIS_MNEMONIC_ADD &&
                 st.insn.operand_count_visible >= 2 &&
                 st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                 st.operands[0].reg.value == ZYDIS_REGISTER_RSP &&
                 st.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        rsp_delta -= static_cast<int64_t>(st.operands[1].imm.value.s);
      } else if (st.insn.meta.category == ZYDIS_CATEGORY_COND_BR ||
                 st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
                 st.insn.meta.category == ZYDIS_CATEGORY_RET) {
        rsp_valid = false;
      }
    }

    // Pass A: Inspect register/memory READS before WRITES.
    if (!self_zero) {
      for (ZyanU8 i = 0; i < st.insn.operand_count_visible; ++i) {
        const auto& op = st.operands[i];
        if (!volatile_clobbered && op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
            (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0) {
          const auto ir = ClassifyIntArgReg(op.reg.value);
          if (ir.slot >= 0 && !int_slots[ir.slot].written) {
            auto& s = int_slots[ir.slot];
            if (!s.read || ir.bits > s.width_bits) {
              s.read = true;
              s.width_bits = ir.bits;
              s.reg_name = ir.name;
            }
          }
          const int xslot = ClassifyXmmArgReg(op.reg.value);
          if (xslot >= 0 && !xmm_slots[xslot].written) {
            auto& s = xmm_slots[xslot];
            const uint32_t xbits = InferXmmScalarBits(st.insn);
            if (!s.read || (s.width_bits == 128 && xbits < 128)) {
              s.read = true;
              s.is_float = true;
              s.width_bits = xbits;
              s.reg_name = CanonicalXmmRegName(xslot);
            }
          }
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
          if (!volatile_clobbered) {
            const auto base_ir = ClassifyIntArgReg(op.mem.base);
            if (base_ir.slot >= 0 && !int_slots[base_ir.slot].written) {
              auto& s = int_slots[base_ir.slot];
              s.read = true;
              s.width_bits = 64;
              s.reg_name = CanonicalIntRegName(base_ir.slot);
              if (st.insn.mnemonic != ZYDIS_MNEMONIC_LEA) {
                s.is_pointer = true;
              }
            }
            const auto idx_ir = ClassifyIntArgReg(op.mem.index);
            if (idx_ir.slot >= 0 && !int_slots[idx_ir.slot].written) {
              auto& s = int_slots[idx_ir.slot];
              if (!s.read || idx_ir.bits > s.width_bits) {
                s.read = true;
                s.width_bits = idx_ir.bits;
                s.reg_name = idx_ir.name;
              }
            }
          }
          // Stack argument read: [rsp + disp] where disp - rsp_delta >= 0x28.
          if (rsp_valid && op.mem.base == ZYDIS_REGISTER_RSP &&
              op.mem.index == ZYDIS_REGISTER_NONE && op.mem.disp.has_displacement &&
              (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0) {
            const int64_t caller_off = op.mem.disp.value - rsp_delta;
            if (caller_off >= 0x28 && caller_off < 0x100 &&
                (caller_off % 8) == 0) {
              const uint32_t uoff = static_cast<uint32_t>(caller_off);
              auto& sa = stack_args[uoff];
              const uint32_t bits =
                  op.size > 0 ? static_cast<uint32_t>(op.size) : 64U;
              if (bits > sa.width_bits) {
                sa.width_bits = bits;
              }
              if (st.insn.operand_count_visible >= 1 &&
                  st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                  ZydisRegisterGetClass(st.operands[0].reg.value) ==
                      ZYDIS_REGCLASS_XMM) {
                sa.is_float = true;
              }
            }
          }
        }
      }
    }

    // Pass B: Track WRITES to volatile argument registers.
    if (!volatile_clobbered) {
      for (ZyanU8 i = 0; i < st.insn.operand_count_visible; ++i) {
        const auto& op = st.operands[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
            (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
          const auto ir = ClassifyIntArgReg(op.reg.value);
          if (ir.slot >= 0) {
            int_slots[ir.slot].written = true;
          }
          const int xslot = ClassifyXmmArgReg(op.reg.value);
          if (xslot >= 0) {
            xmm_slots[xslot].written = true;
          }
        }
      }
    }

    if (st.insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
      volatile_clobbered = true;
    }
    if (st.insn.meta.category == ZYDIS_CATEGORY_RET ||
        st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
      break;
    }
  }

  // 4. Caller-site corroboration via `ExtractCallArgs` (up to 16 call sites).
  uint32_t callsites_checked = 0;
  uint32_t callsite_hits[4] = {};
  std::vector<std::string> callsite_samples[4];
  {
    const auto inc = FindXrefsTo(xrefs, out.begin_rva);
    for (const auto& ref : inc) {
      if (ref.type != XrefType::kCall && ref.type != XrefType::kJump) {
        continue;
      }
      if (callsites_checked >= 16) {
        break;
      }
      ++callsites_checked;
      const auto cargs = ExtractCallArgs(ctx, ref.from_rva);
      const std::string* vals[4] = {&cargs.rcx, &cargs.rdx, &cargs.r8,
                                    &cargs.r9};
      for (int s = 0; s < 4; ++s) {
        if (!vals[s]->empty()) {
          ++callsite_hits[s];
          if (callsite_samples[s].size() < 2 &&
              std::find(callsite_samples[s].begin(), callsite_samples[s].end(),
                        *vals[s]) == callsite_samples[s].end()) {
            callsite_samples[s].push_back(*vals[s]);
          }
        }
      }
    }
  }

  // Assemble register arguments (slots 0..3).
  for (int s = 0; s < 4; ++s) {
    if (xmm_slots[s].read) {
      FunctionArgInfo arg;
      arg.slot_index = s;
      arg.location = xmm_slots[s].reg_name;
      arg.canonical_reg = CanonicalXmmRegName(s);
      arg.width_bits = xmm_slots[s].width_bits;
      arg.is_float = true;
      arg.read_in_callee = true;
      arg.callsites_checked = callsites_checked;
      arg.callsites_populated = callsite_hits[s];
      arg.callsite_samples = callsite_samples[s];
      arg.inferred_type = InferArgTypeName(arg.width_bits, true, false);
      out.args.push_back(std::move(arg));
    } else if (int_slots[s].read) {
      FunctionArgInfo arg;
      arg.slot_index = s;
      arg.location = int_slots[s].reg_name;
      arg.canonical_reg = CanonicalIntRegName(s);
      arg.width_bits = int_slots[s].width_bits;
      arg.is_pointer = int_slots[s].is_pointer;
      arg.read_in_callee = true;
      arg.callsites_checked = callsites_checked;
      arg.callsites_populated = callsite_hits[s];
      arg.callsite_samples = callsite_samples[s];
      arg.inferred_type =
          InferArgTypeName(arg.width_bits, false, arg.is_pointer);
      out.args.push_back(std::move(arg));
    } else if (callsites_checked > 0 && callsite_hits[s] > 0 &&
               out.safetyhook.is_thunk) {
      // Thunk forwards caller-populated register arguments directly.
      FunctionArgInfo arg;
      arg.slot_index = s;
      arg.location = CanonicalIntRegName(s);
      arg.canonical_reg = CanonicalIntRegName(s);
      arg.width_bits = 64;
      arg.read_in_callee = false;
      arg.callsites_checked = callsites_checked;
      arg.callsites_populated = callsite_hits[s];
      arg.callsite_samples = callsite_samples[s];
      arg.inferred_type = "uint64_t / ptr (forwarded)";
      out.args.push_back(std::move(arg));
    }
  }

  // Append stack arguments (slot 4+).
  int stack_slot = 4;
  for (const auto& [off, sa] : stack_args) {
    char loc[32];
    std::snprintf(loc, sizeof(loc), "[rsp+0x%X]", off);
    FunctionArgInfo arg;
    arg.slot_index = stack_slot++;
    arg.location = loc;
    arg.canonical_reg = "stack";
    arg.width_bits = sa.width_bits;
    arg.is_float = sa.is_float;
    arg.read_in_callee = true;
    arg.inferred_type = InferArgTypeName(arg.width_bits, arg.is_float, false);
    out.args.push_back(std::move(arg));
  }

  // 5. Return value analysis across all chunks.
  uint32_t ret_al = 0;
  uint32_t ret_ax = 0;
  uint32_t ret_eax = 0;
  uint32_t ret_rax = 0;
  uint32_t ret_xmm0_32 = 0;
  uint32_t ret_xmm0_64 = 0;
  uint32_t ret_xmm0_128 = 0;
  uint32_t ret_forwarded_call = 0;

  for (size_t ci = 0; ci < chunks.size(); ++ci) {
    const auto& steps =
        (ci == 0)
            ? entry_steps
            : DecodeRangeSteps(*ctx.image, chunks[ci].begin_rva,
                               chunks[ci].end_rva, 512);
    for (size_t i = 0; i < steps.size(); ++i) {
      if (steps[i].insn.meta.category != ZYDIS_CATEGORY_RET) {
        continue;
      }
      // Scan backward up to 12 instructions before this RET.
      bool found_write = false;
      const size_t min_j = (i > 12) ? (i - 12) : 0;
      for (size_t j = i; j-- > min_j;) {
        const auto& prev = steps[j];
        if (prev.insn.meta.category == ZYDIS_CATEGORY_RET ||
            prev.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
          break;
        }
        if (prev.insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
          ++ret_forwarded_call;
          break;
        }
        for (ZyanU8 k = 0; k < prev.insn.operand_count_visible; ++k) {
          const auto& op = prev.operands[k];
          if (op.type != ZYDIS_OPERAND_TYPE_REGISTER ||
              (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) == 0) {
            continue;
          }
          switch (op.reg.value) {
            case ZYDIS_REGISTER_AL:
              ++ret_al;
              found_write = true;
              break;
            case ZYDIS_REGISTER_AX:
              ++ret_ax;
              found_write = true;
              break;
            case ZYDIS_REGISTER_EAX:
              ++ret_eax;
              found_write = true;
              break;
            case ZYDIS_REGISTER_RAX:
              ++ret_rax;
              found_write = true;
              break;
            case ZYDIS_REGISTER_XMM0: {
              const uint32_t xb = InferXmmScalarBits(prev.insn);
              if (xb == 32) {
                ++ret_xmm0_32;
              } else if (xb == 64) {
                ++ret_xmm0_64;
              } else {
                ++ret_xmm0_128;
              }
              found_write = true;
              break;
            }
            default:
              break;
          }
          if (found_write) {
            break;
          }
        }
        if (found_write) {
          break;
        }
        if (!IsEpilogueRegPreserve(prev.insn, prev.operands) &&
            prev.insn.meta.category == ZYDIS_CATEGORY_COND_BR) {
          break;
        }
      }
    }
  }

  if (ret_xmm0_32 + ret_xmm0_64 + ret_xmm0_128 > 0) {
    out.ret.reg = "xmm0";
    out.ret.is_float = true;
    if (ret_xmm0_64 >= ret_xmm0_32 && ret_xmm0_64 > 0) {
      out.ret.width_bits = 64;
      out.ret.inferred_type = "double";
    } else if (ret_xmm0_32 > 0) {
      out.ret.width_bits = 32;
      out.ret.inferred_type = "float";
    } else {
      out.ret.width_bits = 128;
      out.ret.inferred_type = "__m128";
    }
    out.ret.evidence = "writes xmm0 before ret";
  } else if (ret_rax > 0) {
    out.ret.reg = "rax";
    out.ret.width_bits = 64;
    out.ret.inferred_type = "uint64_t / ptr";
    out.ret.evidence = "writes rax before ret";
  } else if (ret_al > 0 && ret_eax == 0) {
    out.ret.reg = "al";
    out.ret.width_bits = 8;
    out.ret.inferred_type = "bool / uint8_t";
    out.ret.evidence = "writes al before ret";
  } else if (ret_eax > 0) {
    out.ret.reg = "eax";
    out.ret.width_bits = 32;
    out.ret.inferred_type = (ret_al > 0) ? "bool / uint32_t" : "uint32_t";
    out.ret.evidence = "writes eax before ret";
  } else if (ret_ax > 0) {
    out.ret.reg = "ax";
    out.ret.width_bits = 16;
    out.ret.inferred_type = "uint16_t";
    out.ret.evidence = "writes ax before ret";
  } else if (out.safetyhook.is_thunk && out.safetyhook.thunk_to != 0) {
    out.ret.reg = "forwarded";
    out.ret.inferred_type = "unknown (tail-call thunk)";
    out.ret.evidence =
        "tail-jumps to " + base::FormatRva(out.safetyhook.thunk_to);
  } else if (ret_forwarded_call > 0) {
    out.ret.reg = "void / forwarded";
    out.ret.inferred_type = "void (or callee return)";
    out.ret.evidence = "call immediately precedes ret";
  }

  // 6. Format compact C-like signature string.
  std::string sig_ret = "void";
  if (out.ret.reg == "al") {
    sig_ret = "bool";
  } else if (out.ret.reg == "ax") {
    sig_ret = "uint16_t";
  } else if (out.ret.reg == "eax") {
    sig_ret = "uint32_t";
  } else if (out.ret.reg == "rax") {
    sig_ret = "uint64_t";
  } else if (out.ret.reg == "xmm0") {
    sig_ret = out.ret.inferred_type;
  }

  std::string fn_name = "sub_" + base::FormatRva(out.begin_rva).substr(2);
  if (ctx.user_symbols != nullptr) {
    if (const auto it = ctx.user_symbols->find(out.begin_rva);
        it != ctx.user_symbols->end()) {
      fn_name = it->second;
    }
  }
  out.formatted_signature = sig_ret + " " + fn_name + "(";
  for (size_t i = 0; i < out.args.size(); ++i) {
    if (i > 0) {
      out.formatted_signature.append(", ");
    }
    out.formatted_signature.append(CompactTypeForSignature(out.args[i]));
    out.formatted_signature.push_back(' ');
    out.formatted_signature.append(out.args[i].location);
  }
  out.formatted_signature.push_back(')');

  return out;
}

}  // namespace reclidra::analysis
