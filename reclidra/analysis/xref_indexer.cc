#include "reclidra/analysis/xref_indexer.h"

#include <algorithm>
#include <cstring>
#include <unordered_set>

#include <Zydis/Zydis.h>

#include "reclidra/pe/relocs.h"

namespace reclidra::analysis {
namespace {

[[nodiscard]] ZydisRegister CanonicalGpr64(ZydisRegister reg) noexcept {
  if (reg == ZYDIS_REGISTER_NONE) {
    return ZYDIS_REGISTER_NONE;
  }
  const ZydisRegister enc =
      ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
  return enc != ZYDIS_REGISTER_NONE ? enc : reg;
}

// Performs a register-tracked backward slice from a `mov [rip+slot], reg` write
// site, following `mov` and `cmovcc` instructions to recover all executable
// function pointer targets (e.g. both DX11 and OpenGL branches of a `cmovnz`).
void CollectSlotWriteTargets(const AnnotationContext& ctx, uint32_t write_rva,
                             uint32_t fn_begin_rva,
                             std::unordered_set<uint32_t>* seen_targets,
                             std::vector<uint32_t>* out_targets) {
  if (ctx.image == nullptr || write_rva < fn_begin_rva) {
    return;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext dctx;

  struct Step {
    uint32_t rva = 0;
    ZydisDecodedInstruction insn{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
  };
  std::vector<Step> window;
  window.reserve(64);

  auto decode_window = [&](uint32_t start_rva) -> bool {
    window.clear();
    if (write_rva < start_rva) {
      return false;
    }
    const uint32_t span = write_rva - start_rva;
    if (span > 65536U) {
      return false;
    }
    const auto code = ctx.image->SliceAtRva(start_rva, span + 16U);
    if (code.empty()) {
      return false;
    }
    size_t off = 0;
    while (off < code.size()) {
      const uint32_t cur_rva = start_rva + static_cast<uint32_t>(off);
      if (cur_rva > write_rva) {
        return false;
      }
      Step st;
      st.rva = cur_rva;
      if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(
              &decoder, &dctx, code.data() + off, code.size() - off,
              &st.insn))) {
        ++off;
        continue;
      }
      if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(
              &decoder, &dctx, &st.insn, st.ops,
              st.insn.operand_count_visible))) {
        off += st.insn.length;
        continue;
      }
      off += st.insn.length;
      if (window.size() >= 64) {
        window.erase(window.begin());
      }
      window.push_back(st);
      if (cur_rva == write_rva) {
        return true;
      }
    }
    return false;
  };

  bool found_write = false;
  if (fn_begin_rva < write_rva) {
    found_write = decode_window(fn_begin_rva);
  } else {
    // Leaf / no-.pdata writer: resync decoding from ~128B before `write_rva`.
    const uint32_t base = write_rva > 128U ? (write_rva - 128U) : 0U;
    for (uint32_t delta = 0; delta < 16U && base + delta < write_rva; ++delta) {
      if (decode_window(base + delta)) {
        found_write = true;
        break;
      }
    }
  }
  if (!found_write || window.empty()) {
    return;
  }

  const auto& wr = window.back();
  if (wr.insn.operand_count_visible < 2 ||
      wr.ops[1].type != ZYDIS_OPERAND_TYPE_REGISTER) {
    return;
  }

  std::unordered_set<ZydisRegister> live_regs;
  const ZydisRegister init_reg = CanonicalGpr64(wr.ops[1].reg.value);
  if (init_reg == ZYDIS_REGISTER_NONE) {
    return;
  }
  live_regs.insert(init_reg);

  for (size_t i = window.size() - 1; i-- > 0 && !live_regs.empty();) {
    const auto& st = window[i];
    if (st.insn.mnemonic == ZYDIS_MNEMONIC_CALL ||
        st.insn.meta.category == ZYDIS_CATEGORY_RET ||
        st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
      break;
    }
    if (st.insn.operand_count_visible < 2 ||
        st.ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER) {
      continue;
    }
    const ZydisRegister dst = CanonicalGpr64(st.ops[0].reg.value);
    if (live_regs.count(dst) == 0) {
      continue;
    }

    if (st.insn.mnemonic == ZYDIS_MNEMONIC_LEA &&
        st.ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
        st.ops[1].mem.base == ZYDIS_REGISTER_RIP) {
      ZyanU64 target_va = 0;
      if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
              &st.insn, &st.ops[1], ctx.image->image_base() + st.rva,
              &target_va))) {
        if (const auto target_rva = ctx.image->VaToRva(target_va);
            target_rva.has_value()) {
          const auto* sec = ctx.image->FindSectionByRva(*target_rva);
          if (sec != nullptr && sec->IsExecutable() &&
              seen_targets->insert(*target_rva).second) {
            out_targets->push_back(*target_rva);
          }
        }
      }
      live_regs.erase(dst);
    } else if (st.insn.meta.category == ZYDIS_CATEGORY_CMOV) {
      // Keep `dst` live (false branch) and also track `src` (true branch).
      if (st.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        const ZydisRegister src = CanonicalGpr64(st.ops[1].reg.value);
        if (src != ZYDIS_REGISTER_NONE) {
          live_regs.insert(src);
        }
      }
    } else if (st.insn.mnemonic == ZYDIS_MNEMONIC_MOV &&
               st.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
      live_regs.erase(dst);
      const ZydisRegister src = CanonicalGpr64(st.ops[1].reg.value);
      if (src != ZYDIS_REGISTER_NONE) {
        live_regs.insert(src);
      }
    } else if ((st.ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
      live_regs.erase(dst);
    }
  }
}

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
  if (insn.mnemonic == ZYDIS_MNEMONIC_LEA) {
    return XrefType::kLea;
  }
  if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
    if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
      return XrefType::kWrite;
    }
    if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0) {
      return XrefType::kRead;
    }
  }
  return XrefType::kData;
}

void ScanCodeRange(const pe::PeImage& image, ZydisDecoder* decoder,
                   std::span<const uint8_t> code, uint32_t base_rva,
                   uint32_t from_func_idx, uint32_t fn_begin, uint32_t fn_end,
                   std::vector<XrefRecord>* xrefs) {
  ZydisDecoderContext ctx;
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

  size_t offset = 0;
  const size_t n = code.size();
  while (offset < n) {
    if (code[offset] == 0xCC) {
      ++offset;
      continue;
    }
    if (from_func_idx == kNoFunction && code[offset] == 0x00 &&
        offset + 1 < n && code[offset + 1] == 0x00) {
      ++offset;
      continue;
    }

    const ZyanStatus st = ZydisDecoderDecodeInstruction(
        decoder, &ctx, code.data() + offset, n - offset, &insn);
    if (!ZYAN_SUCCESS(st)) {
      ++offset;
      continue;
    }

    const uint32_t cur_rva = base_rva + static_cast<uint32_t>(offset);
    offset += insn.length;

    if ((insn.attributes & ZYDIS_ATTRIB_IS_RELATIVE) == 0) {
      continue;
    }
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(
            decoder, &ctx, &insn, operands, insn.operand_count_visible))) {
      continue;
    }

    const uint64_t runtime_va = image.image_base() + cur_rva;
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
      if (!ZYAN_SUCCESS(
              ZydisCalcAbsoluteAddress(&insn, &op, runtime_va, &target_va))) {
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

      xrefs->push_back(XrefRecord{
          .from_rva = cur_rva,
          .to_rva = *target_rva,
          .from_func_idx = from_func_idx,
          .type = xtype,
      });
    }
  }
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
    case XrefType::kRead:
      return "read";
    case XrefType::kWrite:
      return "write";
    case XrefType::kLea:
      return "lea";
  }
  return "unknown";
}

std::vector<XrefRecord> BuildXrefIndex(const pe::PeImage& image,
                                       const pe::PdataTable& pdata) {
  std::vector<XrefRecord> xrefs;
  xrefs.reserve(1024 * 1024);

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

  const auto& funcs = pdata.functions();

  // Pass 1: .pdata-guided scan over executable sections so embedded jump
  // tables and padding cannot desync function decoding, plus gap scans for
  // leaf functions without .pdata entries.
  for (const auto& sec : image.sections()) {
    if (!sec.IsExecutable()) {
      continue;
    }
    const auto code = image.SectionBytes(sec);
    if (code.empty()) {
      continue;
    }
    const uint32_t sec_begin = sec.virtual_address;
    const uint32_t sec_end = sec_begin + static_cast<uint32_t>(code.size());

    auto it = std::lower_bound(
        funcs.begin(), funcs.end(), sec_begin,
        [](const pe::FunctionEntry& fn, uint32_t addr) {
          return fn.end_rva <= addr;
        });

    uint32_t cursor = sec_begin;
    for (; it != funcs.end() && it->begin_rva < sec_end; ++it) {
      const uint32_t fn_start = std::max(it->begin_rva, sec_begin);
      const uint32_t fn_stop = std::min(it->end_rva, sec_end);
      if (fn_start > cursor) {
        // Scan inter-function gap for leaf functions.
        const size_t gap_off = cursor - sec_begin;
        const size_t gap_len = fn_start - cursor;
        ScanCodeRange(image, &decoder, code.subspan(gap_off, gap_len), cursor,
                      kNoFunction, 0, 0, &xrefs);
      }
      if (fn_stop > fn_start) {
        const uint32_t func_idx = static_cast<uint32_t>(it - funcs.begin());
        const size_t fn_off = fn_start - sec_begin;
        const size_t fn_len = fn_stop - fn_start;
        ScanCodeRange(image, &decoder, code.subspan(fn_off, fn_len), fn_start,
                      func_idx, it->begin_rva, it->end_rva, &xrefs);
        cursor = std::max(cursor, fn_stop);
      }
    }

    if (cursor < sec_end) {
      const size_t tail_off = cursor - sec_begin;
      const size_t tail_len = sec_end - cursor;
      ScanCodeRange(image, &decoder, code.subspan(tail_off, tail_len), cursor,
                    kNoFunction, 0, 0, &xrefs);
    }
  }

  // Pass 2: Prefer exact `.reloc` DIR64 pointers (covers both `.rdata` and
  // `.data` with zero false positives). Fall back to 8-byte aligned `.rdata`
  // scanning when `.reloc` is stripped.
  const auto relocs = pe::ParseDir64Relocs(image);
  if (!relocs.empty()) {
    for (const auto& rel : relocs) {
      const auto* sec = image.FindSectionByRva(rel.from_rva);
      if (sec == nullptr || sec->IsExecutable()) {
        continue;
      }
      xrefs.push_back(XrefRecord{
          .from_rva = rel.from_rva,
          .to_rva = rel.target_rva,
          .from_func_idx = kNoFunction,
          .type = XrefType::kPointer,
      });
    }
  } else {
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

  std::vector<pe::FunctionEntry> chunks;
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(rva);
        root != nullptr) {
      summary.begin_rva = root->begin_rva;
      summary.end_rva = root->end_rva;
      if (const auto idx = ctx.pdata->FindIndexContaining(root->begin_rva);
          idx.has_value()) {
        summary.func_idx = *idx;
      }
      summary.from_pdata = true;
      summary.unwind = pe::ParseUnwindInfo(*ctx.image, root->unwind_rva);
      chunks = ctx.pdata->FindChunksForRoot(root->begin_rva);
      if (chunks.empty()) {
        chunks.push_back(*root);
      }
      summary.chunk_count = static_cast<uint32_t>(chunks.size());
    }
  }
  if (!summary.from_pdata) {
    summary.begin_rva = rva;
    summary.end_rva = EstimateLeafFunctionEnd(*ctx.image, rva);
    if (summary.end_rva <= summary.begin_rva) {
      summary.end_rva = rva;
    }
    chunks.push_back(pe::FunctionEntry{
        .begin_rva = summary.begin_rva,
        .end_rva = summary.end_rva,
    });
  }

  // Gather incoming XREFs to function entry.
  const auto inc = FindXrefsTo(xrefs, summary.begin_rva);
  summary.incoming.assign(inc.begin(), inc.end());

  auto is_in_this_function = [&](uint32_t addr) {
    for (const auto& ch : chunks) {
      if (addr >= ch.begin_rva && addr < ch.end_rva) {
        return true;
      }
    }
    return false;
  };

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext dctx;
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

  std::unordered_set<uint32_t> seen_callees;
  std::unordered_set<uint32_t> seen_indirect_calls;
  std::unordered_set<uint32_t> seen_imports;
  std::unordered_set<uint32_t> seen_strings;
  std::unordered_set<uint32_t> seen_vtables;
  std::unordered_set<uint32_t> seen_data;

  for (const auto& ch : chunks) {
    if (ch.end_rva <= ch.begin_rva) {
      continue;
    }
    const auto code =
        ctx.image->SliceAtRva(ch.begin_rva, ch.end_rva - ch.begin_rva);
    if (code.empty()) {
      continue;
    }

    size_t offset = 0;
    while (offset < code.size()) {
      const ZyanStatus st = ZydisDecoderDecodeInstruction(
          &decoder, &dctx, code.data() + offset, code.size() - offset, &insn);
      if (!ZYAN_SUCCESS(st)) {
        ++offset;
        continue;
      }
      const uint32_t cur_rva = ch.begin_rva + static_cast<uint32_t>(offset);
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
          if (const auto* thunk_imp = ResolveIatThunk(ctx, t);
              thunk_imp != nullptr) {
            if (seen_imports.insert(thunk_imp->iat_rva).second) {
              summary.imports.push_back(thunk_imp->FullName());
            }
            continue;
          }
        }

        const XrefType xtype = ClassifyInstructionXref(insn, op);
        if (is_rip_mem && (xtype == XrefType::kCall ||
                           (xtype == XrefType::kJump &&
                            !is_in_this_function(t)))) {
          if (seen_indirect_calls.insert(t).second) {
            IndirectCallRef icall;
            icall.slot_rva = t;
            if (const auto* sec = ctx.image->FindSectionByRva(t);
                sec != nullptr) {
              icall.section = sec->name;
            }
            // Check static initial pointer stored in the slot (if any).
            if (const auto slot_bytes = ctx.image->SliceAtRva(t, 8);
                slot_bytes.size() == 8) {
              uint64_t qword = 0;
              std::memcpy(&qword, slot_bytes.data(), sizeof(qword));
              if (const auto init_rva = ctx.image->VaToRva(qword);
                  init_rva.has_value()) {
                const auto* init_sec = ctx.image->FindSectionByRva(*init_rva);
                if (init_sec != nullptr && init_sec->IsExecutable()) {
                  icall.initial_target_rva = *init_rva;
                }
              }
            }
            // Collect unique writer functions and resolved target pointers.
            std::unordered_set<uint32_t> seen_writers;
            std::unordered_set<uint32_t> seen_targets;
            for (const auto& wref : FindXrefsTo(xrefs, t)) {
              if (wref.type != XrefType::kWrite) {
                continue;
              }
              uint32_t writer_rva = wref.from_rva;
              if (ctx.pdata != nullptr &&
                  wref.from_func_idx != kNoFunction &&
                  wref.from_func_idx < ctx.pdata->functions().size()) {
                writer_rva = ctx.pdata->functions()[wref.from_func_idx].begin_rva;
              }
              if (seen_writers.insert(writer_rva).second) {
                icall.writer_funcs.push_back(writer_rva);
              }
              CollectSlotWriteTargets(ctx, wref.from_rva, writer_rva,
                                      &seen_targets, &icall.writer_targets);
            }
            summary.indirect_calls.push_back(std::move(icall));
          }
          continue;
        }
        if (xtype == XrefType::kCall ||
            (xtype == XrefType::kJump && !is_in_this_function(t))) {
          if (seen_callees.insert(t).second) {
            summary.callees.push_back(t);
          }
          continue;
        }
        if (xtype == XrefType::kJump) {
          continue;
        }

        if (ctx.vtables != nullptr) {
          if (const auto* vt = FindVtableByRva(*ctx.vtables, t);
              vt != nullptr) {
            if (seen_vtables.insert(t).second) {
              summary.vtables.emplace_back(t, vt->name);
            }
            continue;
          }
        }
        if (ctx.strings != nullptr) {
          if (const auto match = FindStringContainingRva(*ctx.strings, t);
              match.has_value()) {
            if (seen_strings.insert(t).second) {
              summary.strings.emplace_back(t, std::string(match->text));
            }
            continue;
          }
        }
        if (seen_data.insert(t).second) {
          summary.data_refs.push_back(t);
        }
      }
    }
  }

  return summary;
}

}  // namespace reclidra::analysis
