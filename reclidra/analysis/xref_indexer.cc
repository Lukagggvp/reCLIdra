#include "reclidra/analysis/xref_indexer.h"

#include <algorithm>
#include <cstring>
#include <unordered_set>

#include <Zydis/Zydis.h>

namespace reclidra::analysis {
namespace {

[[nodiscard]] XrefType ClassifyInstructionXref(
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand& op) noexcept {
  if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
    return XrefType::kCall;
  }
  if (insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
      insn.meta.category == ZYDIS_CATEGORY_COND_BR) {
    return XrefType::kJump;
  }
  if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
    return XrefType::kData;
  }
  return XrefType::kData;
}

}  // namespace

const char* XrefTypeName(XrefType type) noexcept {
  switch (type) {
    case XrefType::kCall:
      return "call";
    case XrefType::kJump:
      return "jmp";
    case XrefType::kData:
      return "data";
    case XrefType::kPointer:
      return "ptr";
  }
  return "unknown";
}

std::vector<XrefRecord> BuildXrefIndex(const pe::PeImage& image,
                                       const pe::PdataTable& pdata) {
  std::vector<XrefRecord> xrefs;
  xrefs.reserve(1024 * 1024);

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext ctx;
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

  const auto& funcs = pdata.functions();

  // Pass 1: Scan all executable sections using fast instruction-only decode
  // with operand decoding only for RIP-relative / branch-relative instructions.
  for (const auto& sec : image.sections()) {
    if (!sec.IsExecutable()) {
      continue;
    }
    const auto code = image.SectionBytes(sec);
    if (code.empty()) {
      continue;
    }

    // Advance `func_cursor` monotonically alongside `cur_rva` for O(1) lookup.
    size_t func_cursor = 0;
    {
      auto it = std::lower_bound(
          funcs.begin(), funcs.end(), sec.virtual_address,
          [](const pe::FunctionEntry& fn, uint32_t addr) {
            return fn.end_rva <= addr;
          });
      func_cursor = static_cast<size_t>(it - funcs.begin());
    }

    size_t offset = 0;
    const size_t n = code.size();
    while (offset < n) {
      // Fast-skip common INT3 (0xCC) inter-function padding runs.
      if (code[offset] == 0xCC) {
        ++offset;
        continue;
      }

      const ZyanStatus st = ZydisDecoderDecodeInstruction(
          &decoder, &ctx, code.data() + offset, n - offset, &insn);
      if (!ZYAN_SUCCESS(st)) {
        ++offset;
        continue;
      }

      const uint32_t cur_rva =
          sec.virtual_address + static_cast<uint32_t>(offset);
      offset += insn.length;

      if ((insn.attributes & ZYDIS_ATTRIB_IS_RELATIVE) == 0) {
        continue;
      }

      if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(
              &decoder, &ctx, &insn, operands, insn.operand_count_visible))) {
        continue;
      }

      while (func_cursor < funcs.size() &&
             funcs[func_cursor].end_rva <= cur_rva) {
        ++func_cursor;
      }
      uint32_t from_func_idx = kNoFunction;
      uint32_t fn_begin = 0;
      uint32_t fn_end = 0;
      if (func_cursor < funcs.size() && funcs[func_cursor].Contains(cur_rva)) {
        from_func_idx = static_cast<uint32_t>(func_cursor);
        fn_begin = funcs[func_cursor].begin_rva;
        fn_end = funcs[func_cursor].end_rva;
      }

      const uint64_t runtime_va = image.image_base() + cur_rva;
      for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
        const auto& op = operands[i];
        const bool is_rel_imm =
            (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative);
        const bool is_rip_mem =
            (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
             op.mem.base == ZYDIS_REGISTER_RIP);
        if (!is_rel_imm && !is_rip_mem) {
          continue;
        }

        ZyanU64 target_va = 0;
        if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, runtime_va,
                                                   &target_va))) {
          continue;
        }
        const auto target_rva = image.VaToRva(target_va);
        if (!target_rva.has_value() || !image.IsValidRva(*target_rva)) {
          continue;
        }

        const XrefType xtype = ClassifyInstructionXref(insn, op);
        // Skip internal intra-function branches (loops/if-else) to keep the
        // index clean and compact; keep recursive calls and tail-calls.
        if (xtype == XrefType::kJump && from_func_idx != kNoFunction &&
            *target_rva > fn_begin && *target_rva < fn_end) {
          continue;
        }

        xrefs.push_back(XrefRecord{
            .from_rva = cur_rva,
            .to_rva = *target_rva,
            .from_func_idx = from_func_idx,
            .type = xtype,
        });
      }
    }
  }

  // Pass 2: Scan 8-byte aligned pointers in read-only data sections (.rdata)
  // to capture VTable slots, callback tables, RTTI links, and pointer arrays.
  const uint64_t min_va = image.image_base() + 0x1000ULL;
  const uint64_t max_va = image.image_base() + image.size_of_image();

  for (const auto& sec : image.sections()) {
    if (sec.IsExecutable() || !sec.IsReadable() || sec.IsWritable()) {
      continue;
    }
    if (sec.name == ".pdata" || sec.name == ".reloc" || sec.name == ".rsrc") {
      continue;
    }
    const auto data = image.SectionBytes(sec);
    for (size_t off = 0; off + 8 <= data.size(); off += 8) {
      uint64_t qword = 0;
      std::memcpy(&qword, data.data() + off, 8);
      if (qword < min_va || qword >= max_va) {
        continue;
      }
      const uint32_t target_rva =
          static_cast<uint32_t>(qword - image.image_base());
      if (!image.IsValidRva(target_rva)) {
        continue;
      }
      xrefs.push_back(XrefRecord{
          .from_rva = sec.virtual_address + static_cast<uint32_t>(off),
          .to_rva = target_rva,
          .from_func_idx = kNoFunction,
          .type = XrefType::kPointer,
      });
    }
  }

  std::sort(xrefs.begin(), xrefs.end(),
            [](const XrefRecord& a, const XrefRecord& b) {
              if (a.to_rva != b.to_rva) {
                return a.to_rva < b.to_rva;
              }
              if (a.from_rva != b.from_rva) {
                return a.from_rva < b.from_rva;
              }
              return static_cast<uint8_t>(a.type) <
                     static_cast<uint8_t>(b.type);
            });

  return xrefs;
}

std::span<const XrefRecord> FindXrefsTo(const std::vector<XrefRecord>& xrefs,
                                        uint32_t to_rva) noexcept {
  auto lo = std::lower_bound(
      xrefs.begin(), xrefs.end(), to_rva,
      [](const XrefRecord& rec, uint32_t addr) { return rec.to_rva < addr; });
  auto hi = std::upper_bound(
      lo, xrefs.end(), to_rva,
      [](uint32_t addr, const XrefRecord& rec) { return addr < rec.to_rva; });
  if (lo == hi) {
    return {};
  }
  return {&(*lo), static_cast<size_t>(hi - lo)};
}

FunctionSummary AnalyzeFunction(const AnnotationContext& ctx,
                                const std::vector<XrefRecord>& xrefs,
                                uint32_t rva) {
  FunctionSummary summary;
  if (ctx.image == nullptr) {
    return summary;
  }

  if (ctx.pdata != nullptr) {
    if (const auto idx = ctx.pdata->FindIndexContaining(rva); idx.has_value()) {
      const auto& fn = ctx.pdata->functions()[*idx];
      summary.begin_rva = fn.begin_rva;
      summary.end_rva = fn.end_rva;
      summary.func_idx = *idx;
      summary.from_pdata = true;
    }
  }
  if (!summary.from_pdata) {
    summary.begin_rva = rva;
    summary.end_rva = rva + 256;
  }

  // Gather incoming XREFs to function entry.
  const auto inc = FindXrefsTo(xrefs, summary.begin_rva);
  summary.incoming.assign(inc.begin(), inc.end());

  // Decode function body with Zydis to extract all outgoing references.
  const auto code =
      ctx.image->SliceAtRva(summary.begin_rva, summary.end_rva - summary.begin_rva);
  if (code.empty()) {
    return summary;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext dctx;
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

  std::unordered_set<uint32_t> seen_callees;
  std::unordered_set<uint32_t> seen_imports;
  std::unordered_set<uint32_t> seen_strings;
  std::unordered_set<uint32_t> seen_vtables;
  std::unordered_set<uint32_t> seen_data;

  size_t offset = 0;
  while (offset < code.size()) {
    const ZyanStatus st = ZydisDecoderDecodeInstruction(
        &decoder, &dctx, code.data() + offset, code.size() - offset, &insn);
    if (!ZYAN_SUCCESS(st)) {
      ++offset;
      continue;
    }
    const uint32_t cur_rva = summary.begin_rva + static_cast<uint32_t>(offset);
    offset += insn.length;

    if ((insn.attributes & ZYDIS_ATTRIB_IS_RELATIVE) == 0) {
      continue;
    }
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(
            &decoder, &dctx, &insn, operands, insn.operand_count_visible))) {
      continue;
    }

    const uint64_t runtime_va = ctx.image->image_base() + cur_rva;
    for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
      const auto& op = operands[i];
      const bool is_rel_imm =
          (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative);
      const bool is_rip_mem = (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                               op.mem.base == ZYDIS_REGISTER_RIP);
      if (!is_rel_imm && !is_rip_mem) {
        continue;
      }

      ZyanU64 target_va = 0;
      if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, runtime_va,
                                                 &target_va))) {
        continue;
      }
      const auto target_rva = ctx.image->VaToRva(target_va);
      if (!target_rva.has_value() || !ctx.image->IsValidRva(*target_rva)) {
        continue;
      }
      const uint32_t t = *target_rva;

      if (ctx.imports != nullptr) {
        if (const auto* imp = ctx.imports->FindByIatRva(t); imp != nullptr) {
          if (seen_imports.insert(t).second) {
            summary.imports.push_back(imp->FullName());
          }
          continue;
        }
      }

      const XrefType xtype = ClassifyInstructionXref(insn, op);
      if (xtype == XrefType::kCall ||
          (xtype == XrefType::kJump &&
           (t < summary.begin_rva || t >= summary.end_rva))) {
        if (seen_callees.insert(t).second) {
          summary.callees.push_back(t);
        }
        continue;
      }
      if (xtype == XrefType::kJump) {
        continue;
      }

      if (ctx.vtables != nullptr) {
        if (const auto* vt = FindVtableByRva(*ctx.vtables, t); vt != nullptr) {
          if (seen_vtables.insert(t).second) {
            summary.vtables.emplace_back(t, vt->name);
          }
          continue;
        }
      }
      if (ctx.strings != nullptr) {
        if (const auto* str = FindStringByRva(*ctx.strings, t);
            str != nullptr) {
          if (seen_strings.insert(t).second) {
            summary.strings.emplace_back(t, str->text);
          }
          continue;
        }
      }
      if (seen_data.insert(t).second) {
        summary.data_refs.push_back(t);
      }
    }
  }

  return summary;
}

}  // namespace reclidra::analysis
