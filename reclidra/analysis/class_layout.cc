#include "reclidra/analysis/class_layout.h"

#include <algorithm>
#include <array>
#include <map>
#include <unordered_set>

#include <Zydis/Zydis.h>

namespace reclidra::analysis {
namespace {

[[nodiscard]] int Gpr64Index(ZydisRegister reg) noexcept {
  switch (reg) {
    case ZYDIS_REGISTER_RAX:
    case ZYDIS_REGISTER_EAX:
    case ZYDIS_REGISTER_AX:
    case ZYDIS_REGISTER_AL:
      return 0;
    case ZYDIS_REGISTER_RCX:
    case ZYDIS_REGISTER_ECX:
    case ZYDIS_REGISTER_CX:
    case ZYDIS_REGISTER_CL:
      return 1;
    case ZYDIS_REGISTER_RDX:
    case ZYDIS_REGISTER_EDX:
    case ZYDIS_REGISTER_DX:
    case ZYDIS_REGISTER_DL:
      return 2;
    case ZYDIS_REGISTER_RBX:
    case ZYDIS_REGISTER_EBX:
    case ZYDIS_REGISTER_BX:
    case ZYDIS_REGISTER_BL:
      return 3;
    case ZYDIS_REGISTER_RSP:
    case ZYDIS_REGISTER_ESP:
      return 4;
    case ZYDIS_REGISTER_RBP:
    case ZYDIS_REGISTER_EBP:
      return 5;
    case ZYDIS_REGISTER_RSI:
    case ZYDIS_REGISTER_ESI:
    case ZYDIS_REGISTER_SI:
    case ZYDIS_REGISTER_SIL:
      return 6;
    case ZYDIS_REGISTER_RDI:
    case ZYDIS_REGISTER_EDI:
    case ZYDIS_REGISTER_DI:
    case ZYDIS_REGISTER_DIL:
      return 7;
    case ZYDIS_REGISTER_R8:
    case ZYDIS_REGISTER_R8D:
    case ZYDIS_REGISTER_R8W:
    case ZYDIS_REGISTER_R8B:
      return 8;
    case ZYDIS_REGISTER_R9:
    case ZYDIS_REGISTER_R9D:
    case ZYDIS_REGISTER_R9W:
    case ZYDIS_REGISTER_R9B:
      return 9;
    case ZYDIS_REGISTER_R10:
    case ZYDIS_REGISTER_R10D:
      return 10;
    case ZYDIS_REGISTER_R11:
    case ZYDIS_REGISTER_R11D:
      return 11;
    case ZYDIS_REGISTER_R12:
    case ZYDIS_REGISTER_R12D:
      return 12;
    case ZYDIS_REGISTER_R13:
    case ZYDIS_REGISTER_R13D:
      return 13;
    case ZYDIS_REGISTER_R14:
    case ZYDIS_REGISTER_R14D:
      return 14;
    case ZYDIS_REGISTER_R15:
    case ZYDIS_REGISTER_R15D:
      return 15;
    default:
      return -1;
  }
}

[[nodiscard]] bool IsFloatInstruction(const ZydisDecodedInstruction& insn,
                                      const ZydisDecodedOperand* ops) noexcept {
  for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
    if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        ops[i].reg.value >= ZYDIS_REGISTER_XMM0 &&
        ops[i].reg.value <= ZYDIS_REGISTER_XMM15) {
      return true;
    }
  }
  return false;
}

struct ThisTrack {
  bool valid = false;
  int32_t delta = 0;
};

void ScanMethodForFields(const AnnotationContext& ctx, uint32_t fn_rva,
                         int32_t initial_this_delta,
                         std::map<int32_t, ClassFieldAccess>* fields) {
  uint32_t begin_rva = fn_rva;
  uint32_t end_rva = 0;
  if (ctx.pdata != nullptr) {
    if (const auto* fn = ctx.pdata->FindContaining(fn_rva); fn != nullptr) {
      begin_rva = fn->begin_rva;
      end_rva = fn->end_rva;
    }
  }
  if (end_rva <= begin_rva) {
    end_rva = EstimateLeafFunctionEnd(*ctx.image, begin_rva);
  }
  if (end_rva <= begin_rva || (end_rva - begin_rva) > 16384U) {
    return;
  }

  const auto code = ctx.image->SliceAtRva(begin_rva, end_rva - begin_rva);
  if (code.empty()) {
    return;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];

  std::array<ThisTrack, 16> regs{};
  regs[1] = ThisTrack{.valid = true, .delta = initial_this_delta};  // rcx

  auto record = [&](int32_t offset, uint8_t size, bool is_float, bool is_read,
                    bool is_write, bool is_subobject) {
    if (offset < 0 || offset >= 0x10000) {
      return;
    }
    auto& acc = (*fields)[offset];
    acc.offset = offset;
    if (size > acc.size) {
      acc.size = size;
    }
    acc.is_float = acc.is_float || is_float;
    acc.is_read = acc.is_read || is_read;
    acc.is_write = acc.is_write || is_write;
    acc.is_subobject = acc.is_subobject || is_subobject;
    if (acc.methods.size() < 5 &&
        std::find(acc.methods.begin(), acc.methods.end(), begin_rva) ==
            acc.methods.end()) {
      acc.methods.push_back(begin_rva);
    }
  };

  size_t offset = 0;
  while (offset < code.size()) {
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
            &decoder, code.data() + offset, code.size() - offset, &insn, ops))) {
      ++offset;
      continue;
    }
    offset += insn.length;

    const auto m = insn.mnemonic;
    const bool is_flt = IsFloatInstruction(insn, ops);

    // Record memory accesses via any register currently tracking `this`.
    for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
      const auto& op = ops[i];
      if (op.type != ZYDIS_OPERAND_TYPE_MEMORY ||
          op.mem.index != ZYDIS_REGISTER_NONE) {
        continue;
      }
      const int base_idx = Gpr64Index(op.mem.base);
      if (base_idx < 0 || !regs[base_idx].valid) {
        continue;
      }
      const int64_t disp =
          op.mem.disp.has_displacement ? op.mem.disp.value : 0;
      const int64_t field_off =
          static_cast<int64_t>(regs[base_idx].delta) + disp;
      if (field_off < 0 || field_off >= 0x10000) {
        continue;
      }

      if (m == ZYDIS_MNEMONIC_LEA) {
        record(static_cast<int32_t>(field_off), 0, false, false, false, true);
      } else {
        const uint8_t sz =
            static_cast<uint8_t>(std::min<uint16_t>(op.size / 8, 16));
        const bool rd = (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0;
        const bool wr = (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
        record(static_cast<int32_t>(field_off), sz, is_flt, rd, wr, false);
      }
    }

    // Update register tracking state.
    if (m == ZYDIS_MNEMONIC_CALL) {
      // Clear Windows x64 volatile registers (rax, rcx, rdx, r8..r11).
      regs[0] = {};
      regs[1] = {};
      regs[2] = {};
      regs[8] = {};
      regs[9] = {};
      regs[10] = {};
      regs[11] = {};
      continue;
    }

    if (insn.operand_count_visible >= 2 &&
        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
      const int dst = Gpr64Index(ops[0].reg.value);
      if (dst >= 0 &&
          (ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
        if (m == ZYDIS_MNEMONIC_MOV &&
            ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
          const int src = Gpr64Index(ops[1].reg.value);
          if (src >= 0 && regs[src].valid) {
            regs[dst] = regs[src];
          } else {
            regs[dst] = {};
          }
        } else if (m == ZYDIS_MNEMONIC_LEA &&
                   ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   ops[1].mem.index == ZYDIS_REGISTER_NONE) {
          const int base = Gpr64Index(ops[1].mem.base);
          if (base >= 0 && regs[base].valid) {
            const int64_t disp =
                ops[1].mem.disp.has_displacement ? ops[1].mem.disp.value : 0;
            const int64_t next = static_cast<int64_t>(regs[base].delta) + disp;
            if (next >= 0 && next < 0x10000) {
              regs[dst] = ThisTrack{.valid = true,
                                    .delta = static_cast<int32_t>(next)};
            } else {
              regs[dst] = {};
            }
          } else {
            regs[dst] = {};
          }
        } else {
          regs[dst] = {};
        }
      }
    }
  }
}

}  // namespace

ClassLayoutResult AnalyzeClassLayout(const AnnotationContext& ctx,
                                     const std::vector<XrefRecord>& xrefs,
                                     const RttiVtableEntry& vtable,
                                     size_t max_methods) {
  ClassLayoutResult res;
  res.class_name = vtable.name;
  res.vtable_rva = vtable.vtable_rva;
  res.vtable_offset = vtable.vtable_offset;
  res.base_classes = vtable.base_classes;

  if (ctx.image == nullptr) {
    return res;
  }

  std::unordered_set<uint32_t> seen_methods;
  std::map<int32_t, ClassFieldAccess> fields;

  // 1. Discover constructors/destructors via incoming `lea` XREFs to vtable.
  const auto refs = FindXrefsTo(xrefs, vtable.vtable_rva);
  for (const auto& ref : refs) {
    if (ref.type != XrefType::kLea && ref.type != XrefType::kData) {
      continue;
    }
    if (ref.from_func_idx == kNoFunction || ctx.pdata == nullptr ||
        ref.from_func_idx >= ctx.pdata->functions().size()) {
      continue;
    }
    const uint32_t fn_rva = ctx.pdata->functions()[ref.from_func_idx].root_rva;
    if (std::find(res.constructors.begin(), res.constructors.end(), fn_rva) ==
        res.constructors.end()) {
      res.constructors.push_back(fn_rva);
    }
    if (res.analyzed_methods.size() < max_methods &&
        seen_methods.insert(fn_rva).second) {
      res.analyzed_methods.push_back(fn_rva);
      ScanMethodForFields(ctx, fn_rva, 0, &fields);
    }
  }

  // 2. Scan VTable slot methods (skipping adjustor thunks or using their
  // target).
  const auto slots = AnalyzeVtableSlots(ctx, vtable.vtable_rva,
                                        vtable.slot_count);
  for (const auto& sl : slots) {
    if (res.analyzed_methods.size() >= max_methods) {
      break;
    }
    if (sl.kind == VtableSlotKind::kInvalid || sl.fn_rva == 0) {
      continue;
    }
    const uint32_t target =
        (sl.kind == VtableSlotKind::kThunk && sl.thunk_target_rva != 0)
            ? sl.thunk_target_rva
            : sl.fn_rva;
    if (seen_methods.insert(target).second) {
      res.analyzed_methods.push_back(target);
      ScanMethodForFields(ctx, target,
                          static_cast<int32_t>(vtable.vtable_offset), &fields);
    }
  }

  res.fields.reserve(fields.size());
  for (auto& [off, acc] : fields) {
    res.fields.push_back(std::move(acc));
  }
  return res;
}

}  // namespace reclidra::analysis
