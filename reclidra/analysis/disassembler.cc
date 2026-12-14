#include "reclidra/analysis/disassembler.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_set>

#include <Zydis/Zydis.h>

#include "reclidra/base/hex.h"

namespace reclidra::analysis {
namespace {

[[nodiscard]] std::string EscapePreview(std::string_view text,
                                        size_t max_chars = 64) {
  std::string out;
  out.reserve(std::min(text.size(), max_chars) + 8);
  size_t emitted = 0;
  for (unsigned char ch : text) {
    if (emitted >= max_chars) {
      out.append("...");
      break;
    }
    switch (ch) {
      case '\r':
        out.append("\\r");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\t':
        out.append("\\t");
        break;
      case '"':
        out.append("\\\"");
        break;
      default:
        out.push_back(static_cast<char>(ch));
        break;
    }
    ++emitted;
  }
  return out;
}

[[nodiscard]] std::optional<uint32_t> ExtractTargetRva(
    const pe::PeImage& image, const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand* operands, uint64_t runtime_addr) noexcept {
  for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
    const auto& op = operands[i];
    if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
      ZyanU64 target_va = 0;
      if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, runtime_addr,
                                                &target_va))) {
        return image.VaToRva(target_va);
      }
    } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
               op.mem.base == ZYDIS_REGISTER_RIP) {
      ZyanU64 target_va = 0;
      if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, runtime_addr,
                                                &target_va))) {
        return image.VaToRva(target_va);
      }
    }
  }
  return std::nullopt;
}

[[nodiscard]] bool IsReturnReg(ZydisRegister reg) noexcept {
  return reg == ZYDIS_REGISTER_RAX || reg == ZYDIS_REGISTER_EAX ||
         reg == ZYDIS_REGISTER_AX || reg == ZYDIS_REGISTER_AL ||
         reg == ZYDIS_REGISTER_XMM0;
}

[[nodiscard]] bool IsSecondArgReg(ZydisRegister reg) noexcept {
  return reg == ZYDIS_REGISTER_RDX || reg == ZYDIS_REGISTER_EDX ||
         reg == ZYDIS_REGISTER_DX || reg == ZYDIS_REGISTER_DL ||
         reg == ZYDIS_REGISTER_XMM1;
}

[[nodiscard]] std::string FormatSignedOffset(int64_t off) {
  char buf[32];
  if (off < 0) {
    std::snprintf(buf, sizeof(buf), "-0x%llX",
                  static_cast<unsigned long long>(-off));
  } else {
    std::snprintf(buf, sizeof(buf), "+0x%llX",
                  static_cast<unsigned long long>(off));
  }
  return buf;
}

struct DecodedStep {
  uint32_t rva = 0;
  ZydisDecodedInstruction insn{};
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
};

// Detects MSVC x64 switch jump tables preceding an indirect `jmp reg`.
[[nodiscard]] std::optional<JumpTableInfo> TryDetectJumpTable(
    const pe::PeImage& image, const std::vector<DecodedStep>& recent,
    uint32_t fn_begin, uint32_t fn_end) {
  if (recent.size() < 3) {
    return std::nullopt;
  }
  const auto& last = recent.back();
  if (last.insn.mnemonic != ZYDIS_MNEMONIC_JMP ||
      last.insn.operand_count_visible < 1 ||
      last.ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER) {
    return std::nullopt;
  }

  // Scan back up to 12 instructions for:
  // 1) `cmp reg, max_case` (gives upper bound on table entries)
  // 2) `lea base_reg, [rip + ...]` (image_base or table_rva)
  // 3) `mov/movsxd reg, dword ptr [base + idx*4 + disp]`
  uint32_t case_count = 0;
  uint32_t table_rva = 0;
  uint32_t base_rva = 0;
  bool found_indexed_load = false;

  const size_t window_start = recent.size() > 12 ? recent.size() - 12 : 0;
  ZydisRegister base_reg = ZYDIS_REGISTER_NONE;

  for (size_t i = recent.size() - 1; i > window_start; --i) {
    const auto& step = recent[i - 1];
    const auto m = step.insn.mnemonic;

    if (!found_indexed_load &&
        (m == ZYDIS_MNEMONIC_MOVSXD || m == ZYDIS_MNEMONIC_MOV) &&
        step.insn.operand_count_visible >= 2 &&
        step.ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
        step.ops[1].mem.scale == 4 &&
        step.ops[1].mem.index != ZYDIS_REGISTER_NONE) {
      base_reg = step.ops[1].mem.base;
      if (step.ops[1].mem.disp.has_displacement &&
          step.ops[1].mem.disp.value > 0) {
        table_rva = static_cast<uint32_t>(step.ops[1].mem.disp.value);
      }
      found_indexed_load = true;
    } else if (m == ZYDIS_MNEMONIC_LEA &&
               step.insn.operand_count_visible >= 2 &&
               step.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
               step.ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
               step.ops[1].mem.base == ZYDIS_REGISTER_RIP) {
      const auto target = ExtractTargetRva(
          image, step.insn, step.ops, image.image_base() + step.rva);
      if (target.has_value() &&
          (base_reg == ZYDIS_REGISTER_NONE ||
           step.ops[0].reg.value == base_reg)) {
        if (table_rva == 0) {
          table_rva = *target;
          base_rva = 0;
        } else {
          base_rva = *target;
          if (base_rva != 0) {
            table_rva += base_rva;
          }
        }
      }
    } else if (case_count == 0 && m == ZYDIS_MNEMONIC_CMP &&
               step.insn.operand_count_visible >= 2 &&
               step.ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
      const uint64_t val = step.ops[1].imm.value.u;
      if (val >= 1 && val <= 255) {
        case_count = static_cast<uint32_t>(val + 1);
      }
    }
  }

  if (!found_indexed_load || table_rva == 0 || !image.IsValidRva(table_rva)) {
    return std::nullopt;
  }

  const uint32_t limit = case_count > 0 ? case_count : 64U;
  std::vector<uint32_t> targets;
  targets.reserve(limit);
  for (uint32_t i = 0; i < limit; ++i) {
    const auto rel = image.ReadI32(table_rva + i * 4U);
    if (!rel.has_value()) {
      break;
    }
    const int64_t candidate = static_cast<int64_t>(base_rva) + *rel;
    if (candidate <= 0 ||
        static_cast<uint64_t>(candidate) >= image.size_of_image()) {
      break;
    }
    const uint32_t target_rva = static_cast<uint32_t>(candidate);
    if (!image.IsExecutableRva(target_rva)) {
      break;
    }
    if (fn_end > fn_begin && (target_rva < fn_begin || target_rva >= fn_end)) {
      // Allow targets in chained chunks only if case_count was explicit; stop
      // otherwise to prevent over-reading past the table.
      if (case_count == 0) {
        break;
      }
    }
    targets.push_back(target_rva);
  }

  if (targets.size() < 2) {
    return std::nullopt;
  }

  return JumpTableInfo{
      .jmp_rva = last.rva,
      .table_rva = table_rva,
      .targets = std::move(targets),
  };
}

void DecodeChunk(const AnnotationContext& ctx, uint32_t start_rva,
                 uint32_t max_end_rva, size_t max_insns, bool stop_on_leaf_end,
                 DisasmResult* result) {
  if (ctx.image == nullptr || result->instructions.size() >= max_insns) {
    return;
  }
  const auto* sec = ctx.image->FindSectionByRva(start_rva);
  if (sec == nullptr) {
    return;
  }

  const size_t remaining_budget = max_insns - result->instructions.size();
  const uint32_t sec_end = sec->virtual_address + sec->raw_size;
  const uint32_t hard_end =
      (max_end_rva > start_rva) ? std::min(max_end_rva, sec_end) : sec_end;
  const size_t max_bytes =
      std::min<size_t>(hard_end - start_rva, remaining_budget * 15);
  const auto code = ctx.image->SliceAtRva(start_rva, max_bytes);
  if (code.empty()) {
    return;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

  ZydisFormatter formatter;
  ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL);
  ZydisFormatterSetProperty(&formatter, ZYDIS_FORMATTER_PROP_HEX_UPPERCASE,
                            ZYAN_TRUE);

  ZydisDecodedInstruction insn;
  ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
  char text_buf[256];

  size_t offset = 0;
  uint32_t max_local_branch_target = start_rva;
  std::vector<DecodedStep> recent;
  recent.reserve(16);

  while (offset < code.size() && result->instructions.size() < max_insns) {
    const uint32_t cur_rva = start_rva + static_cast<uint32_t>(offset);
    if (max_end_rva > start_rva && cur_rva >= max_end_rva) {
      break;
    }
    if (stop_on_leaf_end && code[offset] == 0xCC &&
        cur_rva >= max_local_branch_target) {
      break;
    }

    const ZyanStatus st = ZydisDecoderDecodeFull(
        &decoder, code.data() + offset, code.size() - offset, &insn, operands);
    if (!ZYAN_SUCCESS(st)) {
      DisasmInstruction bad;
      bad.rva = cur_rva;
      bad.length = 1;
      bad.bytes_hex = base::FormatHexBytes(code.subspan(offset, 1));
      bad.text = "db " + bad.bytes_hex;
      result->instructions.push_back(std::move(bad));
      ++offset;
      continue;
    }

    const uint64_t runtime_va = ctx.image->image_base() + cur_rva;
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(
            &formatter, &insn, operands, insn.operand_count_visible, text_buf,
            sizeof(text_buf), runtime_va, ZYAN_NULL))) {
      text_buf[0] = '\0';
    }

    DisasmInstruction item;
    item.rva = cur_rva;
    item.length = insn.length;
    item.bytes_hex = base::FormatHexBytes(code.subspan(offset, insn.length));
    item.text = text_buf;
    item.target_rva =
        ExtractTargetRva(*ctx.image, insn, operands, runtime_va);

    const bool is_branch = (insn.meta.category == ZYDIS_CATEGORY_COND_BR ||
                            insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR);
    if (item.target_rva.has_value()) {
      const uint32_t t = *item.target_rva;
      const bool is_local_jump =
          is_branch && t >= start_rva &&
          (max_end_rva > start_rva ? t < max_end_rva : t < start_rva + 256U);
      if (is_local_jump) {
        if (t > max_local_branch_target) {
          max_local_branch_target = t;
        }
        item.comment = "loc_" + base::FormatRva(t).substr(2);
      } else {
        item.comment = AnnotateTargetRva(ctx, t);
      }
    }

    // Track sliding window for MSVC switch jump table detection.
    if (recent.size() >= 16) {
      recent.erase(recent.begin());
    }
    DecodedStep step;
    step.rva = cur_rva;
    step.insn = insn;
    std::memcpy(step.ops, operands, sizeof(operands));
    recent.push_back(step);

    if (insn.mnemonic == ZYDIS_MNEMONIC_JMP &&
        insn.operand_count_visible >= 1 &&
        operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
      if (auto jt =
              TryDetectJumpTable(*ctx.image, recent, start_rva, max_end_rva);
          jt.has_value()) {
        item.comment = "switch table " + base::FormatRva(jt->table_rva) + " (" +
                       std::to_string(jt->targets.size()) + " cases)";
        result->jump_tables.push_back(std::move(*jt));
      }
    }

    result->instructions.push_back(std::move(item));
    offset += insn.length;

    if (stop_on_leaf_end) {
      const bool is_ret = (insn.mnemonic == ZYDIS_MNEMONIC_RET ||
                           insn.mnemonic == ZYDIS_MNEMONIC_INT3);
      const bool is_tail_jmp =
          (insn.mnemonic == ZYDIS_MNEMONIC_JMP &&
           (!result->instructions.back().target_rva.has_value() ||
            *result->instructions.back().target_rva < start_rva ||
            *result->instructions.back().target_rva >= start_rva + 256U));
      if ((is_ret || is_tail_jmp) &&
          (start_rva + static_cast<uint32_t>(offset)) >
              max_local_branch_target) {
        break;
      }
    }
  }

  const uint32_t chunk_end = start_rva + static_cast<uint32_t>(offset);
  if (result->start_rva == 0) {
    result->start_rva = start_rva;
  }
  if (chunk_end > result->end_rva) {
    result->end_rva = chunk_end;
  }
  if (max_end_rva > start_rva && chunk_end < max_end_rva &&
      result->instructions.size() >= max_insns) {
    result->truncated = true;
  }
}

void MarkBranchTargets(DisasmResult* result) {
  std::unordered_set<uint32_t> targets;
  targets.reserve(result->instructions.size() / 4 + 8);
  for (const auto& ins : result->instructions) {
    if (ins.target_rva.has_value() && ins.comment.starts_with("loc_")) {
      targets.insert(*ins.target_rva);
    }
  }
  for (const auto& jt : result->jump_tables) {
    for (uint32_t t : jt.targets) {
      targets.insert(t);
    }
  }
  for (auto& ins : result->instructions) {
    if (targets.find(ins.rva) != targets.end()) {
      ins.is_branch_target = true;
    }
  }
}

void ClassifySlot(const AnnotationContext& ctx, VtableSlotInfo* slot) {
  const pe::PeImage& image = *ctx.image;
  if (ctx.pdata != nullptr) {
    if (const auto* fn = ctx.pdata->FindExact(slot->fn_rva); fn != nullptr) {
      slot->fn_size = fn->Size();
    }
  }

  const auto code = image.SliceAtRva(slot->fn_rva, 48);
  if (code.empty()) {
    slot->kind = VtableSlotKind::kInvalid;
    slot->summary = "unreadable";
    return;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecodedInstruction insn1;
  ZydisDecodedOperand ops1[ZYDIS_MAX_OPERAND_COUNT];
  if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code.data(), code.size(),
                                           &insn1, ops1))) {
    slot->kind = VtableSlotKind::kInvalid;
    slot->summary = "invalid instruction";
    return;
  }

  // Case 1: Single `ret` stub.
  if (insn1.mnemonic == ZYDIS_MNEMONIC_RET) {
    slot->kind = VtableSlotKind::kStub;
    slot->summary = "ret (empty stub)";
    return;
  }

  // Case 2: Direct tail-jump thunk `jmp target`.
  if (insn1.mnemonic == ZYDIS_MNEMONIC_JMP) {
    const auto target =
        ExtractTargetRva(image, insn1, ops1, image.image_base() + slot->fn_rva);
    if (target.has_value()) {
      slot->kind = VtableSlotKind::kThunk;
      slot->thunk_target_rva = *target;
      slot->summary = "jmp " + base::FormatRva(*target);
      return;
    }
  }

  // Decode second instruction for 2-instruction patterns.
  if (insn1.length < code.size()) {
    ZydisDecodedInstruction insn2;
    ZydisDecodedOperand ops2[ZYDIS_MAX_OPERAND_COUNT];
    if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,
                                            code.data() + insn1.length,
                                            code.size() - insn1.length, &insn2,
                                            ops2))) {
      // Case 3: Multiple-inheritance adjustor thunk:
      // `sub/add rcx, disp; jmp target`.
      if ((insn1.mnemonic == ZYDIS_MNEMONIC_SUB ||
           insn1.mnemonic == ZYDIS_MNEMONIC_ADD) &&
          insn1.operand_count_visible >= 2 &&
          ops1[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
          ops1[0].reg.value == ZYDIS_REGISTER_RCX &&
          ops1[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
          insn2.mnemonic == ZYDIS_MNEMONIC_JMP) {
        const auto target = ExtractTargetRva(
            image, insn2, ops2,
            image.image_base() + slot->fn_rva + insn1.length);
        if (target.has_value()) {
          const int64_t delta = (insn1.mnemonic == ZYDIS_MNEMONIC_SUB)
                                    ? -ops1[1].imm.value.s
                                    : ops1[1].imm.value.s;
          slot->kind = VtableSlotKind::kThunk;
          slot->thunk_target_rva = *target;
          slot->summary = "adjustor(" + FormatSignedOffset(delta) + ") -> jmp " +
                          base::FormatRva(*target);
          return;
        }
      }

      if (insn2.mnemonic == ZYDIS_MNEMONIC_RET) {
        // Case 4: Field getter `mov rax/eax/al/xmm0, [rcx + off]; ret` or
        // `movzx eax, byte/word ptr [rcx + off]; ret`.
        if ((insn1.mnemonic == ZYDIS_MNEMONIC_MOV ||
             insn1.mnemonic == ZYDIS_MNEMONIC_MOVZX ||
             insn1.mnemonic == ZYDIS_MNEMONIC_MOVSX ||
             insn1.mnemonic == ZYDIS_MNEMONIC_MOVSS ||
             insn1.mnemonic == ZYDIS_MNEMONIC_MOVSD) &&
            insn1.operand_count_visible >= 2 &&
            ops1[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            IsReturnReg(ops1[0].reg.value) &&
            ops1[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            ops1[1].mem.base == ZYDIS_REGISTER_RCX &&
            ops1[1].mem.index == ZYDIS_REGISTER_NONE) {
          const int64_t off =
              ops1[1].mem.disp.has_displacement ? ops1[1].mem.disp.value : 0;
          slot->kind = VtableSlotKind::kStub;
          slot->summary = "getter [this" + FormatSignedOffset(off) + "]";
          return;
        }

        // Case 5: Address-of field getter `lea rax, [rcx + off]; ret`.
        if (insn1.mnemonic == ZYDIS_MNEMONIC_LEA &&
            insn1.operand_count_visible >= 2 &&
            ops1[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            ops1[0].reg.value == ZYDIS_REGISTER_RAX &&
            ops1[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            ops1[1].mem.base == ZYDIS_REGISTER_RCX &&
            ops1[1].mem.index == ZYDIS_REGISTER_NONE) {
          const int64_t off =
              ops1[1].mem.disp.has_displacement ? ops1[1].mem.disp.value : 0;
          slot->kind = VtableSlotKind::kStub;
          slot->summary = "addr [this" + FormatSignedOffset(off) + "]";
          return;
        }

        // Case 6: Field setter `mov [rcx + off], rdx/edx/dl/xmm1; ret`.
        if ((insn1.mnemonic == ZYDIS_MNEMONIC_MOV ||
             insn1.mnemonic == ZYDIS_MNEMONIC_MOVSS ||
             insn1.mnemonic == ZYDIS_MNEMONIC_MOVSD) &&
            insn1.operand_count_visible >= 2 &&
            ops1[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            ops1[0].mem.base == ZYDIS_REGISTER_RCX &&
            ops1[0].mem.index == ZYDIS_REGISTER_NONE &&
            ops1[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            IsSecondArgReg(ops1[1].reg.value)) {
          const int64_t off =
              ops1[0].mem.disp.has_displacement ? ops1[0].mem.disp.value : 0;
          slot->kind = VtableSlotKind::kStub;
          slot->summary = "setter [this" + FormatSignedOffset(off) + "]";
          return;
        }

        // Case 7: Constant return stub (`xor eax, eax; ret` / `mov eax, imm; ret`).
        if (insn1.mnemonic == ZYDIS_MNEMONIC_XOR ||
            insn1.mnemonic == ZYDIS_MNEMONIC_MOV) {
          ZydisFormatter formatter;
          ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL);
          char buf[96];
          if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(
                  &formatter, &insn1, ops1, insn1.operand_count_visible, buf,
                  sizeof(buf), image.image_base() + slot->fn_rva, ZYAN_NULL))) {
            slot->kind = VtableSlotKind::kStub;
            slot->summary = std::string(buf) + "; ret";
            return;
          }
        }
      }
    }
  }

  // Case 8: Deleting destructor heuristic on slot 0 (`test dl, 1` or `and edx, 1`).
  bool is_deleting_dtor = false;
  if (slot->index == 0) {
    size_t off = 0;
    for (int k = 0; k < 12 && off < code.size(); ++k) {
      ZydisDecodedInstruction ins;
      ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
      if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
              &decoder, code.data() + off, code.size() - off, &ins, ops))) {
        break;
      }
      if ((ins.mnemonic == ZYDIS_MNEMONIC_TEST ||
           ins.mnemonic == ZYDIS_MNEMONIC_AND) &&
          ins.operand_count_visible >= 2 &&
          ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
          (ops[0].reg.value == ZYDIS_REGISTER_DL ||
           ops[0].reg.value == ZYDIS_REGISTER_EDX ||
           ops[0].reg.value == ZYDIS_REGISTER_RDX ||
           ops[0].reg.value == ZYDIS_REGISTER_BL ||
           ops[0].reg.value == ZYDIS_REGISTER_EBX ||
           ops[0].reg.value == ZYDIS_REGISTER_SIL ||
           ops[0].reg.value == ZYDIS_REGISTER_DIL) &&
          ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
          ops[1].imm.value.u == 1) {
        is_deleting_dtor = true;
        break;
      }
      off += ins.length;
    }
  }

  slot->kind = VtableSlotKind::kFunction;
  std::string base_desc =
      slot->fn_size > 0 ? ("size " + std::to_string(slot->fn_size) + "B")
                        : "leaf/no-pdata";
  if (is_deleting_dtor) {
    slot->summary = "deleting dtor (" + base_desc + ")";
  } else {
    slot->summary = std::move(base_desc);
  }
}

}  // namespace

const pe::ImportEntry* ResolveIatThunk(const AnnotationContext& ctx,
                                       uint32_t rva) noexcept {
  if (ctx.image == nullptr || ctx.imports == nullptr) {
    return nullptr;
  }
  const auto bytes = ctx.image->SliceAtRva(rva, 6);
  if (bytes.size() < 6 || bytes[0] != 0xFF || bytes[1] != 0x25) {
    return nullptr;
  }
  int32_t disp = 0;
  std::memcpy(&disp, bytes.data() + 2, 4);
  const int64_t target = static_cast<int64_t>(rva) + 6 + disp;
  if (target <= 0 ||
      static_cast<uint64_t>(target) >= ctx.image->size_of_image()) {
    return nullptr;
  }
  return ctx.imports->FindByIatRva(static_cast<uint32_t>(target));
}

std::string AnnotateTargetRva(const AnnotationContext& ctx,
                              uint32_t target_rva) {
  if (ctx.user_symbols != nullptr) {
    if (const auto it = ctx.user_symbols->find(target_rva);
        it != ctx.user_symbols->end()) {
      return "sym: " + it->second;
    }
  }
  if (ctx.imports != nullptr) {
    if (const auto* imp = ctx.imports->FindByIatRva(target_rva);
        imp != nullptr) {
      return "imp: " + imp->FullName();
    }
    if (const auto* thunk_imp = ResolveIatThunk(ctx, target_rva);
        thunk_imp != nullptr) {
      return "imp_thunk: " + thunk_imp->FullName();
    }
  }
  if (ctx.exports != nullptr) {
    if (const auto* exp = pe::FindExportByRva(*ctx.exports, target_rva);
        exp != nullptr && !exp->name.empty()) {
      return "exp: " + exp->name;
    }
  }
  if (ctx.vtables != nullptr) {
    if (const auto* vt = FindVtableByRva(*ctx.vtables, target_rva);
        vt != nullptr) {
      if (vt->vtable_offset == 0) {
        return "vtable: " + vt->name;
      }
      return "vtable: " + vt->name + "+" + base::FormatRva(vt->vtable_offset);
    }
  }
  if (ctx.strings != nullptr) {
    if (const auto match = FindStringContainingRva(*ctx.strings, target_rva);
        match.has_value()) {
      const std::string prefix = match->entry->is_utf16 ? "L\"" : "\"";
      if (match->byte_offset == 0) {
        return prefix + EscapePreview(match->text) + "\"";
      }
      return "suffix " + prefix + EscapePreview(match->text) + "\"";
    }
  }
  if (ctx.pdata != nullptr) {
    if (const auto* fn = ctx.pdata->FindExact(target_rva); fn != nullptr) {
      return "sub_" + base::FormatRva(fn->begin_rva).substr(2);
    }
  }
  return "rva " + base::FormatRva(target_rva);
}

uint32_t EstimateLeafFunctionEnd(const pe::PeImage& image, uint32_t start_rva,
                                 size_t max_bytes, size_t max_insns) {
  const auto code = image.SliceAtRva(start_rva, max_bytes);
  if (code.empty()) {
    return start_rva;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];

  size_t offset = 0;
  size_t count = 0;
  uint32_t max_local_target = start_rva;

  while (offset < code.size() && count < max_insns) {
    const uint32_t cur_rva = start_rva + static_cast<uint32_t>(offset);
    if (code[offset] == 0xCC && cur_rva >= max_local_target) {
      break;
    }
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
            &decoder, code.data() + offset, code.size() - offset, &insn, ops))) {
      ++offset;
      ++count;
      continue;
    }

    const uint64_t runtime_va = image.image_base() + cur_rva;
    const bool is_branch = (insn.meta.category == ZYDIS_CATEGORY_COND_BR ||
                            insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR);
    const auto target =
        is_branch ? ExtractTargetRva(image, insn, ops, runtime_va)
                  : std::nullopt;
    if (target.has_value() && *target >= start_rva &&
        *target < start_rva + static_cast<uint32_t>(code.size())) {
      if (*target > max_local_target) {
        max_local_target = *target;
      }
    }

    offset += insn.length;
    ++count;

    const bool is_ret = (insn.mnemonic == ZYDIS_MNEMONIC_RET ||
                         insn.mnemonic == ZYDIS_MNEMONIC_INT3);
    const bool is_tail_jmp =
        (insn.mnemonic == ZYDIS_MNEMONIC_JMP &&
         (!target.has_value() || *target < start_rva ||
          *target >= start_rva + static_cast<uint32_t>(code.size())));
    if ((is_ret || is_tail_jmp) &&
        (start_rva + static_cast<uint32_t>(offset)) > max_local_target) {
      break;
    }
  }

  return start_rva + static_cast<uint32_t>(offset);
}

DisasmResult DisassembleFunction(const AnnotationContext& ctx, uint32_t rva,
                                 size_t max_insns) {
  DisasmResult result;
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(rva);
        root != nullptr) {
      result.used_pdata = true;
      const auto chunks = ctx.pdata->FindChunksForRoot(root->begin_rva);
      result.chunk_count =
          chunks.empty() ? 1U : static_cast<uint32_t>(chunks.size());
      if (chunks.empty()) {
        DecodeChunk(ctx, root->begin_rva, root->end_rva, max_insns,
                    /*stop_on_leaf_end=*/false, &result);
      } else {
        for (const auto& ch : chunks) {
          DecodeChunk(ctx, ch.begin_rva, ch.end_rva, max_insns,
                      /*stop_on_leaf_end=*/false, &result);
          if (result.instructions.size() >= max_insns) {
            break;
          }
        }
      }
      MarkBranchTargets(&result);
      return result;
    }
  }
  DecodeChunk(ctx, rva, 0, std::min<size_t>(max_insns, 64),
              /*stop_on_leaf_end=*/true, &result);
  MarkBranchTargets(&result);
  return result;
}

DisasmResult DisassembleRange(const AnnotationContext& ctx, uint32_t start_rva,
                              size_t count) {
  DisasmResult result;
  DecodeChunk(ctx, start_rva, 0, count, /*stop_on_leaf_end=*/false, &result);
  MarkBranchTargets(&result);
  return result;
}

std::vector<VtableSlotInfo> AnalyzeVtableSlots(const AnnotationContext& ctx,
                                               uint32_t vtable_rva,
                                               uint32_t count) {
  std::vector<VtableSlotInfo> slots;
  if (ctx.image == nullptr) {
    return slots;
  }

  uint32_t limit = count;
  if (limit == 0 && ctx.vtables != nullptr) {
    if (const auto* vt = FindVtableByRva(*ctx.vtables, vtable_rva);
        vt != nullptr && vt->slot_count > 0) {
      limit = vt->slot_count;
    }
  }
  const bool auto_stop = (limit == 0);
  if (limit == 0) {
    limit = 64;
  }

  slots.reserve(limit);
  for (uint32_t i = 0; i < limit; ++i) {
    const auto fn_va = ctx.image->ReadU64(vtable_rva + i * 8);
    if (!fn_va.has_value()) {
      break;
    }
    const auto fn_rva = ctx.image->VaToRva(*fn_va);
    if (!fn_rva.has_value() || !ctx.image->IsExecutableRva(*fn_rva)) {
      if (auto_stop) {
        break;
      }
      slots.push_back(VtableSlotInfo{
          .index = i,
          .fn_rva = 0,
          .fn_size = 0,
          .kind = VtableSlotKind::kInvalid,
          .thunk_target_rva = 0,
          .summary = "non-code (" + base::FormatVa(*fn_va) + ")",
      });
      continue;
    }

    VtableSlotInfo info;
    info.index = i;
    info.fn_rva = *fn_rva;
    ClassifySlot(ctx, &info);
    slots.push_back(std::move(info));
  }
  return slots;
}

const char* VtableSlotKindName(VtableSlotKind kind) noexcept {
  switch (kind) {
    case VtableSlotKind::kFunction:
      return "func";
    case VtableSlotKind::kStub:
      return "stub";
    case VtableSlotKind::kThunk:
      return "thunk";
    case VtableSlotKind::kInvalid:
      return "invalid";
  }
  return "unknown";
}

}  // namespace reclidra::analysis
