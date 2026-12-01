#include "reclidra/analysis/disassembler.h"

#include <algorithm>
#include <string>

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

[[nodiscard]] std::string BuildComment(const AnnotationContext& ctx,
                                       uint32_t target_rva) {
  if (ctx.imports != nullptr) {
    if (const auto* imp = ctx.imports->FindByIatRva(target_rva);
        imp != nullptr) {
      return "imp: " + imp->FullName();
    }
  }
  if (ctx.vtables != nullptr) {
    if (const auto* vt = FindVtableByRva(*ctx.vtables, target_rva);
        vt != nullptr) {
      if (vt->vtable_offset == 0) {
        return "vtable: " + vt->name;
      }
      return "vtable: " + vt->name + "+" +
             base::FormatRva(vt->vtable_offset);
    }
  }
  if (ctx.strings != nullptr) {
    if (const auto* str = FindStringByRva(*ctx.strings, target_rva);
        str != nullptr) {
      return std::string(str->is_utf16 ? "L\"" : "\"") +
             EscapePreview(str->text) + "\"";
    }
  }
  if (ctx.pdata != nullptr) {
    if (const auto* fn = ctx.pdata->FindExact(target_rva); fn != nullptr) {
      return "sub_" + base::FormatRva(fn->begin_rva).substr(2);
    }
  }
  return "rva " + base::FormatRva(target_rva);
}

void DecodeInstructions(const AnnotationContext& ctx, uint32_t start_rva,
                        uint32_t max_end_rva, size_t max_insns,
                        DisasmResult* result) {
  if (ctx.image == nullptr || max_insns == 0) {
    return;
  }
  const auto* sec = ctx.image->FindSectionByRva(start_rva);
  if (sec == nullptr) {
    return;
  }

  const uint32_t sec_end = sec->virtual_address + sec->raw_size;
  const uint32_t hard_end =
      (max_end_rva > start_rva) ? std::min(max_end_rva, sec_end) : sec_end;
  const size_t max_bytes =
      std::min<size_t>(hard_end - start_rva, max_insns * 15);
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
  result->instructions.reserve(std::min<size_t>(max_insns, 256));

  while (offset < code.size() && result->instructions.size() < max_insns) {
    const uint32_t cur_rva = start_rva + static_cast<uint32_t>(offset);
    if (max_end_rva > start_rva && cur_rva >= max_end_rva) {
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
    if (item.target_rva.has_value()) {
      item.comment = BuildComment(ctx, *item.target_rva);
    }

    result->instructions.push_back(std::move(item));
    offset += insn.length;
  }

  result->start_rva = start_rva;
  result->end_rva = start_rva + static_cast<uint32_t>(offset);
  if (max_end_rva > start_rva && result->end_rva < max_end_rva &&
      result->instructions.size() >= max_insns) {
    result->truncated = true;
  }
}

void ClassifySlot(const pe::PeImage& image, const pe::PdataTable* pdata,
                  VtableSlotInfo* slot) {
  if (pdata != nullptr) {
    if (const auto* fn = pdata->FindExact(slot->fn_rva); fn != nullptr) {
      slot->fn_size = fn->Size();
    }
  }

  const auto code = image.SliceAtRva(slot->fn_rva, 32);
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

  // Case 3: Two-instruction constant return stub (`xor eax, eax; ret` or
  // `mov eax/al, imm; ret`).
  if (insn1.length < code.size() &&
      (insn1.mnemonic == ZYDIS_MNEMONIC_XOR ||
       insn1.mnemonic == ZYDIS_MNEMONIC_MOV)) {
    ZydisDecodedInstruction insn2;
    ZydisDecodedOperand ops2[ZYDIS_MAX_OPERAND_COUNT];
    if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder,
                                            code.data() + insn1.length,
                                            code.size() - insn1.length, &insn2,
                                            ops2)) &&
        insn2.mnemonic == ZYDIS_MNEMONIC_RET) {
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

  slot->kind = VtableSlotKind::kFunction;
  slot->summary =
      slot->fn_size > 0 ? ("size " + std::to_string(slot->fn_size) + "B")
                        : "leaf/no-pdata";
}

}  // namespace

DisasmResult DisassembleFunction(const AnnotationContext& ctx, uint32_t rva,
                                 size_t max_insns) {
  DisasmResult result;
  if (ctx.pdata != nullptr) {
    if (const auto* fn = ctx.pdata->FindContaining(rva); fn != nullptr) {
      result.used_pdata = true;
      DecodeInstructions(ctx, fn->begin_rva, fn->end_rva, max_insns, &result);
      return result;
    }
  }
  DecodeInstructions(ctx, rva, 0, std::min<size_t>(max_insns, 64), &result);
  return result;
}

DisasmResult DisassembleRange(const AnnotationContext& ctx, uint32_t start_rva,
                              size_t count) {
  DisasmResult result;
  DecodeInstructions(ctx, start_rva, 0, count, &result);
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
    ClassifySlot(*ctx.image, ctx.pdata, &info);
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
