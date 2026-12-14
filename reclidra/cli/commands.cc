#include "reclidra/cli/commands.h"

#include <algorithm>
#include <cstdio>
#include <iomanip>
#include <string>
#include <vector>

#include "reclidra/analysis/call_args.h"
#include "reclidra/analysis/call_graph.h"
#include "reclidra/analysis/class_layout.h"
#include "reclidra/analysis/disassembler.h"
#include "reclidra/analysis/function_signature.h"
#include "reclidra/analysis/index_diff.h"
#include "reclidra/analysis/pattern_scanner.h"
#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/analysis/string_scanner.h"
#include "reclidra/analysis/xref_indexer.h"
#include "reclidra/base/glob.h"
#include "reclidra/base/hex.h"
#include "reclidra/base/json_writer.h"
#include "reclidra/cache/symbol_store.h"
#include "reclidra/pe/exports.h"

namespace reclidra::cli {
namespace {

[[nodiscard]] cache::IndexOptions MakeIndexOptions(const ParsedArgs& args) {
  return cache::IndexOptions{
      .use_cache = !args.no_cache,
      .force_rebuild = args.rebuild,
      .cache_dir_override = args.cache_dir,
  };
}

[[nodiscard]] std::string FormatRvaLabel(
    uint32_t rva,
    const std::unordered_map<uint32_t, std::string>* symbols = nullptr) {
  if (symbols != nullptr) {
    if (const auto it = symbols->find(rva); it != symbols->end()) {
      return it->second;
    }
  }
  return "sub_" + base::FormatRva(rva).substr(2);
}

[[nodiscard]] std::string FormatFuncLabel(
    const pe::PdataTable& pdata, uint32_t func_idx,
    const std::unordered_map<uint32_t, std::string>* symbols = nullptr) {
  if (func_idx == analysis::kNoFunction ||
      func_idx >= pdata.functions().size()) {
    return "<none>";
  }
  return FormatRvaLabel(pdata.functions()[func_idx].begin_rva, symbols);
}

[[nodiscard]] std::string FormatXrefOrigin(
    const cache::BinaryIndex& idx, const analysis::XrefRecord& ref,
    const std::unordered_map<uint32_t, std::string>* symbols = nullptr) {
  if (ref.from_func_idx != analysis::kNoFunction &&
      ref.from_func_idx < idx.pdata.functions().size()) {
    return FormatFuncLabel(idx.pdata, ref.from_func_idx, symbols);
  }
  if (ref.type == analysis::XrefType::kPointer && !idx.vtables.empty()) {
    auto it = std::upper_bound(
        idx.vtables.begin(), idx.vtables.end(), ref.from_rva,
        [](uint32_t addr, const analysis::RttiVtableEntry& vt) {
          return addr < vt.vtable_rva;
        });
    if (it != idx.vtables.begin()) {
      --it;
      const uint32_t end_rva = it->vtable_rva + it->slot_count * 8;
      if (ref.from_rva >= it->vtable_rva && ref.from_rva < end_rva &&
          ((ref.from_rva - it->vtable_rva) % 8) == 0) {
        const uint32_t slot = (ref.from_rva - it->vtable_rva) / 8;
        return it->name + "::vtable[" + std::to_string(slot) + "]";
      }
    }
  }
  return "<none>";
}

void WriteListPaginationStatus(base::JsonWriter& jw, size_t total, size_t end,
                               size_t limit) {
  const bool partial = (end < total);
  jw.Field("status", partial ? "partial" : "complete");
  if (partial) {
    jw.Key("next_call");
    jw.BeginObject();
    jw.FieldUint("offset", end);
    jw.FieldUint("limit", limit);
    jw.EndObject();
  }
}

void WriteDisasmPaginationStatus(base::JsonWriter& jw,
                                 const analysis::DisasmResult& res,
                                 size_t next_count) {
  const bool partial = res.truncated && !res.instructions.empty();
  jw.Field("status", partial ? "partial" : "complete");
  if (partial) {
    const auto& last = res.instructions.back();
    const uint32_t next_rva = last.rva + last.length;
    jw.Key("next_call");
    jw.BeginObject();
    jw.Field("command", "disasm");
    jw.FieldHex32("rva", next_rva);
    jw.FieldUint("count", next_count);
    jw.EndObject();
  }
}

[[nodiscard]] bool CallGraphHasTruncation(const analysis::CallGraphNode& node) {
  if (node.truncated_by_depth || node.truncated_by_limit) {
    return true;
  }
  for (const auto& ch : node.children) {
    if (CallGraphHasTruncation(ch)) {
      return true;
    }
  }
  return false;
}

[[nodiscard]] std::string EscapeInline(std::string_view text,
                                       size_t max_chars = 120) {
  std::string out;
  out.reserve(std::min(text.size(), max_chars) + 8);
  size_t count = 0;
  for (unsigned char ch : text) {
    if (count >= max_chars) {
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
      default:
        out.push_back(static_cast<char>(ch));
        break;
    }
    ++count;
  }
  return out;
}

[[nodiscard]] std::pair<size_t, size_t> SliceWindow(size_t total, size_t offset,
                                                    size_t limit) noexcept {
  const size_t start = std::min(offset, total);
  const size_t end =
      (limit == 0) ? total : std::min(total, start + limit);
  return {start, end};
}

[[nodiscard]] bool MatchesXrefType(analysis::XrefType type,
                                   std::string_view filter) noexcept {
  if (filter.empty() || filter == "all") {
    return true;
  }
  if (filter == "data") {
    return type == analysis::XrefType::kData ||
           type == analysis::XrefType::kRead ||
           type == analysis::XrefType::kWrite ||
           type == analysis::XrefType::kLea;
  }
  return filter == analysis::XrefTypeName(type);
}

int CmdInfo(Session& session, const ParsedArgs& args, std::ostream& out,
            std::ostream& err) {
  std::string warn;
  if (!args.no_cache || args.rebuild) {
    session.EnsureIndex(MakeIndexOptions(args), &warn);
    if (!warn.empty()) {
      err << "[warn] " << warn << "\n";
    }
  }

  const auto& img = session.image();
  const auto pdb = pe::ParsePdbInfo(img);
  const auto exports = pe::ParseExports(img);

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.Field("target", session.target_path());
    jw.FieldHex64("image_base", img.image_base());
    jw.FieldHex32("size_of_image", img.size_of_image());
    jw.FieldHex32("entry_point_rva", img.entry_point_rva());
    jw.FieldHex32("time_date_stamp", img.time_date_stamp());
    jw.FieldUint("file_size", img.raw_bytes().size());
    jw.FieldUint("exports_count", exports.size());
    if (pdb.has_value()) {
      jw.Key("pdb");
      jw.BeginObject();
      jw.Field("path", pdb->path);
      jw.Field("guid", pdb->guid);
      jw.FieldUint("age", pdb->age);
      jw.EndObject();
    }
    jw.Key("sections");
    jw.BeginArray();
    for (const auto& s : img.sections()) {
      jw.BeginObject();
      jw.Field("name", s.name);
      jw.FieldHex32("rva", s.virtual_address);
      jw.FieldHex32("virtual_size", s.virtual_size);
      jw.FieldHex32("raw_offset", s.raw_offset);
      jw.FieldHex32("raw_size", s.raw_size);
      jw.Field("perms", s.PermissionsString());
      jw.EndObject();
    }
    jw.EndArray();

    if (session.has_index()) {
      const auto& idx = session.index();
      jw.Key("index");
      jw.BeginObject();
      jw.Field("cache_path", session.cache_path());
      jw.FieldBool("loaded_from_cache", session.timings().loaded_from_cache);
      jw.FieldUint("functions", idx.pdata.functions().size());
      jw.FieldUint("imports", idx.imports.entries().size());
      jw.FieldUint("strings", idx.strings.size());
      jw.FieldUint("rtti_vtables", idx.vtables.size());
      jw.FieldUint("xrefs", idx.xrefs.size());
      jw.EndObject();
    }
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "Target:          " << session.target_path() << "\n";
  out << "ImageBase:       " << base::FormatVa(img.image_base()) << "\n";
  out << "SizeOfImage:     " << base::FormatRva(img.size_of_image()) << " ("
      << img.size_of_image() << " bytes)\n";
  out << "EntryPoint RVA:  " << base::FormatRva(img.entry_point_rva()) << "\n";
  out << "TimeDateStamp:   " << base::FormatRva(img.time_date_stamp()) << "\n";
  out << "FileSize:        " << img.raw_bytes().size() << " bytes\n";
  out << "Exports:         " << exports.size() << "\n";
  if (pdb.has_value()) {
    out << "PDB:             " << pdb->path << " (GUID " << pdb->guid
        << ", age " << pdb->age << ")\n";
  }

  out << "\nSections (" << img.sections().size() << "):\n";
  for (const auto& s : img.sections()) {
    char line[160];
    std::snprintf(line, sizeof(line),
                  "  %-8s  RVA=0x%08X  VSize=0x%08X  Raw=0x%08X  RSize=0x%08X  %s\n",
                  s.name.c_str(), s.virtual_address, s.virtual_size,
                  s.raw_offset, s.raw_size, s.PermissionsString().c_str());
    out << line;
  }

  if (session.has_index()) {
    const auto& idx = session.index();
    const auto& t = session.timings();
    char line[256];
    std::snprintf(line, sizeof(line),
                  "\nIndex (%s in %.1f ms): funcs=%zu  imports=%zu  "
                  "strings=%zu  rtti_vtables=%zu  xrefs=%zu\n",
                  t.loaded_from_cache ? "cached" : "built", t.total_ms,
                  idx.pdata.functions().size(), idx.imports.entries().size(),
                  idx.strings.size(), idx.vtables.size(), idx.xrefs.size());
    out << line;
    out << "CacheFile:       " << session.cache_path() << "\n";
  }
  return 0;
}

int CmdIndex(Session& session, const ParsedArgs& args, std::ostream& out,
             std::ostream& err) {
  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  const auto& t = session.timings();

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.Field("cache_path", session.cache_path());
    jw.FieldBool("loaded_from_cache", t.loaded_from_cache);
    jw.FieldUint("functions", idx.pdata.functions().size());
    jw.FieldUint("imports", idx.imports.entries().size());
    jw.FieldUint("strings", idx.strings.size());
    jw.FieldUint("rtti_vtables", idx.vtables.size());
    jw.FieldUint("xrefs", idx.xrefs.size());
    jw.FieldUint("total_ms", static_cast<uint64_t>(t.total_ms));
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  char buf[320];
  std::snprintf(
      buf, sizeof(buf),
      "Index %s in %.1f ms (pdata=%.1f, imports=%.1f, strings=%.1f, "
      "rtti=%.1f, xrefs=%.1f, cache_io=%.1f)\n",
      t.loaded_from_cache ? "loaded from cache" : "built", t.total_ms,
      t.pdata_ms, t.imports_ms, t.strings_ms, t.rtti_ms, t.xrefs_ms,
      t.cache_io_ms);
  out << buf;
  out << "  Functions:    " << idx.pdata.functions().size() << "\n";
  out << "  Imports:      " << idx.imports.entries().size() << "\n";
  out << "  Strings:      " << idx.strings.size() << "\n";
  out << "  RTTI VTables: " << idx.vtables.size() << "\n";
  out << "  XREFs:        " << idx.xrefs.size() << "\n";
  out << "  CachePath:    " << session.cache_path() << "\n";
  return 0;
}

int CmdStr(Session& session, const ParsedArgs& args, std::ostream& out,
           std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: str requires <query>\n";
    return 1;
  }
  const std::string& query = args.positional[0];
  const bool use_glob = base::HasGlobWildcards(query);

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  std::vector<const analysis::StringEntry*> matches;
  for (const auto& s : idx.strings) {
    const bool hit = use_glob
                         ? base::GlobMatch(query, s.text, args.icase)
                         : base::ContainsSubstring(s.text, query, args.icase);
    if (hit) {
      matches.push_back(&s);
    }
  }

  const auto [start, end] = SliceWindow(matches.size(), args.offset, args.limit);

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.Field("query", query);
    jw.FieldUint("total", matches.size());
    jw.FieldUint("offset", start);
    jw.FieldUint("shown", end - start);
    WriteListPaginationStatus(jw, matches.size(), end, args.limit);
    jw.Key("matches");
    jw.BeginArray();
    for (size_t i = start; i < end; ++i) {
      const auto* s = matches[i];
      const auto refs = analysis::FindXrefsTo(idx.xrefs, s->rva);
      jw.BeginObject();
      jw.FieldHex32("rva", s->rva);
      jw.FieldBool("utf16", s->is_utf16);
      jw.Field("text", s->text);
      jw.FieldUint("xref_count", refs.size());
      if (args.show_xrefs) {
        jw.Key("xrefs");
        jw.BeginArray();
        const size_t xcap = std::min<size_t>(refs.size(), 32);
        for (size_t k = 0; k < xcap; ++k) {
          jw.BeginObject();
          jw.FieldHex32("from_rva", refs[k].from_rva);
          jw.Field("type", analysis::XrefTypeName(refs[k].type));
          jw.Field("func", FormatXrefOrigin(idx, refs[k], &session.symbols()));
          jw.EndObject();
        }
        jw.EndArray();
      }
      jw.EndObject();
    }
    jw.EndArray();
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "Strings matching \"" << query << "\" (" << matches.size()
      << " total):\n";
  for (size_t i = start; i < end; ++i) {
    const auto* s = matches[i];
    const auto refs = analysis::FindXrefsTo(idx.xrefs, s->rva);
    out << "  " << base::FormatRva(s->rva) << " ["
        << (s->is_utf16 ? "utf16" : "ascii") << ", xrefs=" << refs.size()
        << "] \"" << EscapeInline(s->text) << "\"\n";
    if (args.show_xrefs && !refs.empty()) {
      const size_t xcap = std::min<size_t>(refs.size(), 20);
      for (size_t k = 0; k < xcap; ++k) {
        out << "      <- [" << analysis::XrefTypeName(refs[k].type) << "] "
            << base::FormatRva(refs[k].from_rva) << " in "
            << FormatXrefOrigin(idx, refs[k], &session.symbols()) << "\n";
      }
      if (refs.size() > xcap) {
        out << "      ... (" << (refs.size() - xcap) << " more xrefs)\n";
      }
    }
  }
  if (end < matches.size()) {
    out << "... shown " << (end - start) << " of " << matches.size()
        << " (use --offset / --limit)\n";
  }
  return 0;
}

int CmdRtti(Session& session, const ParsedArgs& args, std::ostream& out,
            std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: rtti requires <pattern>\n";
    return 1;
  }
  const std::string& pattern = args.positional[0];
  const bool use_glob = base::HasGlobWildcards(pattern);

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  auto matches_filters = [&](const analysis::RttiVtableEntry& vt) -> bool {
    if (args.primary_only && vt.vtable_offset != 0) {
      return false;
    }
    if (!args.base_filter.empty()) {
      bool has_base = false;
      for (const auto& b : vt.base_classes) {
        if (base::GlobMatch(args.base_filter, b.name, args.icase)) {
          has_base = true;
          break;
        }
      }
      if (!has_base) {
        return false;
      }
    }
    for (const auto& ex : args.exclude_globs) {
      const bool excluded =
          base::HasGlobWildcards(ex)
              ? base::GlobMatch(ex, vt.name, args.icase)
              : base::ContainsSubstring(vt.name, ex, args.icase);
      if (excluded) {
        return false;
      }
    }
    return true;
  };

  std::vector<const analysis::RttiVtableEntry*> exact;
  std::vector<const analysis::RttiVtableEntry*> partial;
  for (const auto& vt : idx.vtables) {
    if (!matches_filters(vt)) {
      continue;
    }
    if (use_glob) {
      if (base::GlobMatch(pattern, vt.name, args.icase) ||
          base::GlobMatch(pattern, vt.mangled_name, args.icase)) {
        partial.push_back(&vt);
      }
    } else {
      const bool is_exact =
          base::GlobMatch(pattern, vt.name, args.icase) ||
          base::GlobMatch(pattern, vt.mangled_name, args.icase);
      if (is_exact) {
        exact.push_back(&vt);
      } else if (base::ContainsSubstring(vt.name, pattern, args.icase) ||
                 base::ContainsSubstring(vt.mangled_name, pattern,
                                         args.icase)) {
        partial.push_back(&vt);
      }
    }
  }

  std::vector<const analysis::RttiVtableEntry*> matches;
  matches.reserve(exact.size() + partial.size());
  matches.insert(matches.end(), exact.begin(), exact.end());
  matches.insert(matches.end(), partial.begin(), partial.end());

  const auto [start, end] = SliceWindow(matches.size(), args.offset, args.limit);
  const auto ctx = idx.MakeAnnotationContext(session.image(), &session.symbols());

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.Field("pattern", pattern);
    jw.FieldUint("total", matches.size());
    jw.FieldUint("offset", start);
    jw.FieldUint("shown", end - start);
    WriteListPaginationStatus(jw, matches.size(), end, args.limit);
    jw.Key("matches");
    jw.BeginArray();
    for (size_t i = start; i < end; ++i) {
      const auto* vt = matches[i];
      jw.BeginObject();
      jw.Field("name", vt->name);
      jw.Field("mangled", vt->mangled_name);
      jw.FieldHex32("vtable_rva", vt->vtable_rva);
      jw.FieldHex32("col_rva", vt->col_rva);
      jw.FieldHex32("td_rva", vt->td_rva);
      jw.FieldHex32("vtable_offset", vt->vtable_offset);
      jw.FieldUint("slot_count", vt->slot_count);
      jw.Key("base_classes");
      jw.BeginArray();
      for (const auto& b : vt->base_classes) {
        jw.BeginObject();
        jw.Field("name", b.name);
        jw.FieldInt("mdisp", b.mdisp);
        jw.FieldInt("pdisp", b.pdisp);
        jw.FieldInt("vdisp", b.vdisp);
        jw.FieldUint("num_contained_bases", b.num_contained_bases);
        jw.EndObject();
      }
      jw.EndArray();
      if (args.show_slots) {
        const uint32_t cap =
            args.count.has_value() ? static_cast<uint32_t>(*args.count) : 15U;
        const uint32_t sc =
            vt->slot_count > 0 ? std::min<uint32_t>(vt->slot_count, cap) : cap;
        const auto slots = analysis::AnalyzeVtableSlots(ctx, vt->vtable_rva, sc);
        jw.Key("slots");
        jw.BeginArray();
        for (const auto& sl : slots) {
          jw.BeginObject();
          jw.FieldUint("index", sl.index);
          jw.FieldHex32("fn_rva", sl.fn_rva);
          jw.FieldUint("fn_size", sl.fn_size);
          jw.Field("kind", analysis::VtableSlotKindName(sl.kind));
          jw.Field("summary", sl.summary);
          jw.EndObject();
        }
        jw.EndArray();
      }
      jw.EndObject();
    }
    jw.EndArray();
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "RTTI VTables matching \"" << pattern << "\" (" << matches.size()
      << " total):\n";
  for (size_t i = start; i < end; ++i) {
    const auto* vt = matches[i];
    out << "  " << vt->name;
    if (vt->vtable_offset != 0) {
      out << " [offset +0x" << std::hex << std::uppercase << vt->vtable_offset
          << std::dec << "]";
    }
    out << "\n";
    out << "    VTable=" << base::FormatRva(vt->vtable_rva)
        << "  COL=" << base::FormatRva(vt->col_rva)
        << "  TD=" << base::FormatRva(vt->td_rva)
        << "  Slots=" << vt->slot_count << "\n";
    if (!vt->base_classes.empty()) {
      out << "    Bases: ";
      for (size_t b = 0; b < vt->base_classes.size(); ++b) {
        if (b > 0) {
          out << " -> ";
        }
        const auto& bc = vt->base_classes[b];
        out << bc.name;
        if (bc.mdisp != 0) {
          out << "[+0x" << std::hex << std::uppercase << bc.mdisp << std::dec
              << "]";
        }
      }
      out << "\n";
    }
    if (args.show_slots) {
      const uint32_t cap =
          args.count.has_value() ? static_cast<uint32_t>(*args.count) : 20U;
      const uint32_t sc =
          vt->slot_count > 0 ? std::min<uint32_t>(vt->slot_count, cap) : cap;
      const auto slots = analysis::AnalyzeVtableSlots(ctx, vt->vtable_rva, sc);
      for (const auto& sl : slots) {
        char buf[160];
        std::snprintf(buf, sizeof(buf), "      [%2u] %s  %-6s  %s\n", sl.index,
                      base::FormatRva(sl.fn_rva).c_str(),
                      analysis::VtableSlotKindName(sl.kind),
                      sl.summary.c_str());
        out << buf;
      }
    }
  }
  if (end < matches.size()) {
    out << "... shown " << (end - start) << " of " << matches.size()
        << " (use --offset / --limit)\n";
  }
  return 0;
}

int CmdSlots(Session& session, const ParsedArgs& args, std::ostream& out,
             std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: slots requires <vtable_rva>\n";
    return 1;
  }
  const auto rva =
      base::ParseRva(args.positional[0], session.image().image_base());
  if (!rva.has_value()) {
    err << "error: invalid RVA/VA: " << args.positional[0] << "\n";
    return 1;
  }

  uint32_t count = args.count.has_value() ? static_cast<uint32_t>(*args.count)
                                          : 0U;
  if (count == 0 && args.positional.size() >= 2) {
    if (const auto c = base::ParseU64(args.positional[1]); c.has_value()) {
      count = static_cast<uint32_t>(*c);
    }
  }

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  const auto ctx = idx.MakeAnnotationContext(session.image(), &session.symbols());
  const auto* vt = analysis::FindVtableByRva(idx.vtables, *rva);
  const auto slots = analysis::AnalyzeVtableSlots(ctx, *rva, count);

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.FieldHex32("vtable_rva", *rva);
    if (vt != nullptr) {
      jw.Field("class_name", vt->name);
    }
    jw.Key("slots");
    jw.BeginArray();
    for (const auto& sl : slots) {
      jw.BeginObject();
      jw.FieldUint("index", sl.index);
      jw.FieldHex32("fn_rva", sl.fn_rva);
      jw.FieldUint("fn_size", sl.fn_size);
      jw.Field("kind", analysis::VtableSlotKindName(sl.kind));
      if (sl.thunk_target_rva != 0) {
        jw.FieldHex32("thunk_target_rva", sl.thunk_target_rva);
      }
      jw.Field("summary", sl.summary);
      jw.EndObject();
    }
    jw.EndArray();
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "VTable " << base::FormatRva(*rva);
  if (vt != nullptr) {
    out << " (" << vt->name << ")";
  }
  out << " - " << slots.size() << " slots:\n";
  for (const auto& sl : slots) {
    char buf[160];
    std::snprintf(buf, sizeof(buf), "  Slot %2u (+0x%03X): %s  %-6s  %s\n",
                  sl.index, sl.index * 8, base::FormatRva(sl.fn_rva).c_str(),
                  analysis::VtableSlotKindName(sl.kind), sl.summary.c_str());
    out << buf;
  }
  return 0;
}

int CmdXrefs(Session& session, const ParsedArgs& args, std::ostream& out,
             std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: xrefs requires <rva>\n";
    return 1;
  }
  const auto rva =
      base::ParseRva(args.positional[0], session.image().image_base());
  if (!rva.has_value()) {
    err << "error: invalid RVA/VA: " << args.positional[0] << "\n";
    return 1;
  }

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  const auto all_refs = analysis::FindXrefsTo(idx.xrefs, *rva);
  std::vector<analysis::XrefRecord> filtered;
  filtered.reserve(all_refs.size());
  for (const auto& ref : all_refs) {
    if (MatchesXrefType(ref.type, args.xref_type)) {
      filtered.push_back(ref);
    }
  }

  const auto [start, end] =
      SliceWindow(filtered.size(), args.offset, args.limit);
  const auto ctx = idx.MakeAnnotationContext(session.image(), &session.symbols());

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.FieldHex32("target_rva", *rva);
    jw.Field("type_filter", args.xref_type);
    jw.FieldUint("total", filtered.size());
    jw.FieldUint("offset", start);
    jw.FieldUint("shown", end - start);
    WriteListPaginationStatus(jw, filtered.size(), end, args.limit);
    jw.Key("xrefs");
    jw.BeginArray();
    for (size_t i = start; i < end; ++i) {
      const auto& ref = filtered[i];
      jw.BeginObject();
      jw.FieldHex32("from_rva", ref.from_rva);
      jw.Field("type", analysis::XrefTypeName(ref.type));
      jw.Field("func", FormatXrefOrigin(idx, ref, &session.symbols()));
      if (args.show_args && (ref.type == analysis::XrefType::kCall ||
                             ref.type == analysis::XrefType::kJump)) {
        const auto cargs = analysis::ExtractCallArgs(ctx, ref.from_rva);
        if (!cargs.Empty()) {
          jw.Key("args");
          jw.BeginObject();
          if (!cargs.rcx.empty()) jw.Field("rcx", cargs.rcx);
          if (!cargs.rdx.empty()) jw.Field("rdx", cargs.rdx);
          if (!cargs.r8.empty()) jw.Field("r8", cargs.r8);
          if (!cargs.r9.empty()) jw.Field("r9", cargs.r9);
          jw.EndObject();
        }
      }
      jw.EndObject();
    }
    jw.EndArray();
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "XREFs to " << base::FormatRva(*rva) << " (filter=" << args.xref_type
      << ", total=" << filtered.size() << "):\n";
  for (size_t i = start; i < end; ++i) {
    const auto& ref = filtered[i];
    char line[160];
    std::snprintf(line, sizeof(line), "  [%-5s] %s  in %s",
                  analysis::XrefTypeName(ref.type),
                  base::FormatRva(ref.from_rva).c_str(),
                  FormatXrefOrigin(idx, ref, &session.symbols()).c_str());
    out << line;
    if (args.show_args && (ref.type == analysis::XrefType::kCall ||
                           ref.type == analysis::XrefType::kJump)) {
      const auto cargs = analysis::ExtractCallArgs(ctx, ref.from_rva);
      if (!cargs.Empty()) {
        out << "  (" << cargs.FormatCompact() << ")";
      }
    }
    out << "\n";
  }
  if (end < filtered.size()) {
    out << "... shown " << (end - start) << " of " << filtered.size()
        << " (use --offset / --limit)\n";
  }
  return 0;
}

int CmdFunc(Session& session, const ParsedArgs& args, std::ostream& out,
            std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: func requires <rva>\n";
    return 1;
  }
  const auto rva =
      base::ParseRva(args.positional[0], session.image().image_base());
  if (!rva.has_value()) {
    err << "error: invalid RVA/VA: " << args.positional[0] << "\n";
    return 1;
  }

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  const auto ctx = idx.MakeAnnotationContext(session.image(), &session.symbols());
  const auto fn = analysis::AnalyzeFunction(ctx, idx.xrefs, *rva);
  const uint32_t size = fn.end_rva > fn.begin_rva ? (fn.end_rva - fn.begin_rva)
                                                  : 0;

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.FieldHex32("begin_rva", fn.begin_rva);
    jw.FieldHex32("end_rva", fn.end_rva);
    jw.FieldUint("size", size);
    jw.FieldBool("from_pdata", fn.from_pdata);
    jw.FieldUint("chunk_count", fn.chunk_count);
    if (fn.unwind.has_value()) {
      jw.Key("unwind");
      jw.BeginObject();
      jw.FieldUint("frame_size", fn.unwind->stack_frame_size);
      jw.FieldUint("prolog_size", fn.unwind->prolog_size);
      if (fn.unwind->handler_rva != 0) {
        jw.FieldHex32("handler_rva", fn.unwind->handler_rva);
      }
      jw.Key("saved_regs");
      jw.BeginArray();
      for (const auto& reg : fn.unwind->saved_regs) {
        jw.String(reg);
      }
      jw.EndArray();
      jw.EndObject();
    }

    jw.Key("incoming");
    jw.BeginArray();
    for (const auto& inc : fn.incoming) {
      jw.BeginObject();
      jw.FieldHex32("from_rva", inc.from_rva);
      jw.Field("type", analysis::XrefTypeName(inc.type));
      jw.Field("func", FormatXrefOrigin(idx, inc, &session.symbols()));
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("callees");
    jw.BeginArray();
    for (uint32_t c : fn.callees) {
      jw.String(base::FormatRva(c));
    }
    jw.EndArray();

    jw.Key("indirect_calls");
    jw.BeginArray();
    for (const auto& ic : fn.indirect_calls) {
      jw.BeginObject();
      jw.FieldHex32("slot_rva", ic.slot_rva);
      if (!ic.section.empty()) {
        jw.Field("section", ic.section);
      }
      if (ic.initial_target_rva != 0) {
        jw.FieldHex32("initial_target_rva", ic.initial_target_rva);
      }
      jw.Key("writer_funcs");
      jw.BeginArray();
      for (uint32_t w : ic.writer_funcs) {
        jw.String(base::FormatRva(w));
      }
      jw.EndArray();
      if (!ic.writer_targets.empty()) {
        jw.Key("writer_targets");
        jw.BeginArray();
        for (uint32_t wt : ic.writer_targets) {
          jw.String(base::FormatRva(wt));
        }
        jw.EndArray();
      }
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("imports");
    jw.BeginArray();
    for (const auto& imp : fn.imports) {
      jw.String(imp);
    }
    jw.EndArray();

    jw.Key("vtables");
    jw.BeginArray();
    for (const auto& [vrva, vname] : fn.vtables) {
      jw.BeginObject();
      jw.FieldHex32("rva", vrva);
      jw.Field("name", vname);
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("strings");
    jw.BeginArray();
    for (const auto& [srva, stext] : fn.strings) {
      jw.BeginObject();
      jw.FieldHex32("rva", srva);
      jw.Field("text", stext);
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("data_refs");
    jw.BeginArray();
    for (uint32_t drva : fn.data_refs) {
      jw.String(base::FormatRva(drva));
    }
    jw.EndArray();

    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "Function " << FormatRvaLabel(fn.begin_rva, &session.symbols()) << " ["
      << base::FormatRva(fn.begin_rva) << " .. " << base::FormatRva(fn.end_rva)
      << "]  size=" << size << "B"
      << (fn.from_pdata ? " (.pdata" : " (no .pdata, estimated")
      << (fn.chunk_count > 1 ? ", " + std::to_string(fn.chunk_count) + " chunks)"
                             : ")")
      << "\n";
  if (fn.unwind.has_value()) {
    out << "  Unwind: frame=0x" << std::hex << std::uppercase
        << fn.unwind->stack_frame_size << std::dec
        << "B  prolog=" << static_cast<unsigned>(fn.unwind->prolog_size) << "B";
    if (!fn.unwind->saved_regs.empty()) {
      out << "  saved=[";
      for (size_t i = 0; i < fn.unwind->saved_regs.size(); ++i) {
        if (i > 0) out << ",";
        out << fn.unwind->saved_regs[i];
      }
      out << "]";
    }
    if (fn.unwind->handler_rva != 0) {
      out << "  handler=" << base::FormatRva(fn.unwind->handler_rva);
    }
    out << "\n";
  }

  const size_t cap = (args.limit == 0) ? 1000000 : args.limit;
  out << "  Incoming XREFs (" << fn.incoming.size() << "):\n";
  for (size_t i = 0; i < std::min(fn.incoming.size(), cap); ++i) {
    const auto& inc = fn.incoming[i];
    out << "    [" << analysis::XrefTypeName(inc.type) << "] "
        << base::FormatRva(inc.from_rva) << " in "
        << FormatXrefOrigin(idx, inc, &session.symbols()) << "\n";
  }

  out << "  Callees (" << fn.callees.size() << "):\n";
  for (size_t i = 0; i < std::min(fn.callees.size(), cap); ++i) {
    out << "    " << base::FormatRva(fn.callees[i]) << "\n";
  }

  if (!fn.indirect_calls.empty()) {
    out << "  Indirect Calls (.data fn ptrs) (" << fn.indirect_calls.size()
        << "):\n";
    for (const auto& ic : fn.indirect_calls) {
      out << "    " << base::FormatRva(ic.slot_rva);
      if (!ic.section.empty()) {
        out << " [" << ic.section << "]";
      }
      if (ic.initial_target_rva != 0) {
        out << "  init=" << FormatRvaLabel(ic.initial_target_rva, &session.symbols())
            << " (" << base::FormatRva(ic.initial_target_rva) << ")";
      }
      if (!ic.writer_targets.empty()) {
        out << "  targets=[";
        const size_t tcap = std::min<size_t>(ic.writer_targets.size(), 6);
        for (size_t t = 0; t < tcap; ++t) {
          if (t > 0) out << ", ";
          out << FormatRvaLabel(ic.writer_targets[t], &session.symbols());
        }
        if (ic.writer_targets.size() > tcap) {
          out << ", ...";
        }
        out << "]";
      }
      if (!ic.writer_funcs.empty()) {
        out << "  writers=[";
        const size_t wcap = std::min<size_t>(ic.writer_funcs.size(), 6);
        for (size_t w = 0; w < wcap; ++w) {
          if (w > 0) out << ", ";
          out << FormatRvaLabel(ic.writer_funcs[w], &session.symbols());
        }
        if (ic.writer_funcs.size() > wcap) {
          out << ", ...";
        }
        out << "]";
      }
      out << "\n";
    }
  }

  if (!fn.imports.empty()) {
    out << "  Imports (" << fn.imports.size() << "):\n";
    for (const auto& imp : fn.imports) {
      out << "    " << imp << "\n";
    }
  }
  if (!fn.vtables.empty()) {
    out << "  RTTI VTables (" << fn.vtables.size() << "):\n";
    for (const auto& [vrva, vname] : fn.vtables) {
      out << "    " << base::FormatRva(vrva) << "  " << vname << "\n";
    }
  }
  if (!fn.strings.empty()) {
    out << "  Strings (" << fn.strings.size() << "):\n";
    for (const auto& [srva, stext] : fn.strings) {
      out << "    " << base::FormatRva(srva) << "  \"" << EscapeInline(stext)
          << "\"\n";
    }
  }
  if (!fn.data_refs.empty()) {
    out << "  Data Refs (" << fn.data_refs.size() << "):\n";
    for (size_t i = 0; i < std::min(fn.data_refs.size(), cap); ++i) {
      out << "    " << base::FormatRva(fn.data_refs[i]) << "\n";
    }
  }
  return 0;
}

int CmdDisasm(Session& session, const ParsedArgs& args, std::ostream& out,
              std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: disasm requires <rva>\n";
    return 1;
  }
  const auto rva =
      base::ParseRva(args.positional[0], session.image().image_base());
  if (!rva.has_value()) {
    err << "error: invalid RVA/VA: " << args.positional[0] << "\n";
    return 1;
  }

  std::optional<size_t> explicit_count = args.count;
  if (!explicit_count.has_value() && args.positional.size() >= 2) {
    if (const auto c = base::ParseU64(args.positional[1]); c.has_value()) {
      explicit_count = static_cast<size_t>(*c);
    }
  }

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  const auto ctx = idx.MakeAnnotationContext(session.image(), &session.symbols());
  const auto res = explicit_count.has_value()
                       ? analysis::DisassembleRange(ctx, *rva, *explicit_count)
                       : analysis::DisassembleFunction(ctx, *rva,
                                                       args.max_insns);

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.FieldHex32("start_rva", res.start_rva);
    jw.FieldHex32("end_rva", res.end_rva);
    jw.FieldBool("used_pdata", res.used_pdata);
    jw.FieldBool("truncated", res.truncated);
    WriteDisasmPaginationStatus(
        jw, res, explicit_count.value_or(args.max_insns));
    jw.FieldUint("chunk_count", res.chunk_count);
    jw.Key("instructions");
    jw.BeginArray();
    for (const auto& ins : res.instructions) {
      jw.BeginObject();
      jw.FieldHex32("rva", ins.rva);
      if (ins.is_branch_target) {
        jw.FieldBool("branch_target", true);
      }
      jw.Field("bytes", ins.bytes_hex);
      jw.Field("text", ins.text);
      if (ins.target_rva.has_value()) {
        jw.FieldHex32("target_rva", *ins.target_rva);
      }
      if (!ins.comment.empty()) {
        jw.Field("comment", ins.comment);
      }
      jw.EndObject();
    }
    jw.EndArray();
    if (!res.jump_tables.empty()) {
      jw.Key("jump_tables");
      jw.BeginArray();
      for (const auto& jt : res.jump_tables) {
        jw.BeginObject();
        jw.FieldHex32("jmp_rva", jt.jmp_rva);
        jw.FieldHex32("table_rva", jt.table_rva);
        jw.Key("targets");
        jw.BeginArray();
        for (uint32_t t : jt.targets) {
          jw.String(base::FormatRva(t));
        }
        jw.EndArray();
        jw.EndObject();
      }
      jw.EndArray();
    }
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "Disasm [" << base::FormatRva(res.start_rva) << " .. "
      << base::FormatRva(res.end_rva) << "] (" << res.instructions.size()
      << " insns" << (res.used_pdata ? ", .pdata" : "")
      << (res.chunk_count > 1 ? ", " + std::to_string(res.chunk_count) + " chunks"
                              : "")
      << (res.truncated ? ", truncated" : "") << "):\n";

  for (const auto& ins : res.instructions) {
    if (ins.is_branch_target) {
      out << "loc_" << base::FormatRva(ins.rva).substr(2) << ":\n";
    }
    out << "  " << base::FormatRva(ins.rva) << "  " << std::left
        << std::setw(24) << ins.bytes_hex << "  " << std::setw(42) << ins.text;
    if (!ins.comment.empty()) {
      out << " ; " << ins.comment;
    }
    out << "\n";
  }
  if (!res.jump_tables.empty()) {
    out << "\nJump Tables (" << res.jump_tables.size() << "):\n";
    for (const auto& jt : res.jump_tables) {
      out << "  jmp " << base::FormatRva(jt.jmp_rva) << " -> table "
          << base::FormatRva(jt.table_rva) << " (" << jt.targets.size()
          << " cases): ";
      const size_t cap = std::min<size_t>(jt.targets.size(), 16);
      for (size_t i = 0; i < cap; ++i) {
        if (i > 0) out << ", ";
        out << base::FormatRva(jt.targets[i]);
      }
      if (jt.targets.size() > cap) {
        out << ", ...";
      }
      out << "\n";
    }
  }
  if (res.truncated) {
    out << "... truncated at --max-insns " << args.max_insns << "\n";
  }
  return 0;
}

int CmdFind(Session& session, const ParsedArgs& args, std::ostream& out,
            std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: find requires <hex_pattern>\n";
    return 1;
  }
  std::string pat_err;
  const auto pat = analysis::ParseBytePattern(args.positional[0], &pat_err);
  if (!pat.has_value()) {
    err << "error: " << pat_err << "\n";
    return 1;
  }

  const auto pdata =
      session.has_index() ? session.index().pdata
                          : pe::PdataTable::Parse(session.image());
  const size_t scan_cap =
      (args.limit == 0) ? 0 : (args.offset + args.limit + 1);
  const auto matches = analysis::ScanPattern(session.image(), *pat,
                                             args.section_filter, scan_cap);
  const bool has_more = (scan_cap != 0 && matches.size() >= scan_cap);
  const size_t visible_total =
      has_more ? (args.offset + args.limit) : matches.size();
  const auto [start, end] =
      SliceWindow(visible_total, args.offset, args.limit);

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.Field("pattern", args.positional[0]);
    jw.FieldBool("has_more", has_more);
    jw.Key("matches");
    jw.BeginArray();
    for (size_t i = start; i < end; ++i) {
      const auto& m = matches[i];
      const auto fn_idx = pdata.FindIndexContaining(m.rva);
      jw.BeginObject();
      jw.FieldHex32("rva", m.rva);
      jw.Field("section", m.section);
      jw.Field("func", FormatFuncLabel(
                           pdata, fn_idx.value_or(analysis::kNoFunction)));
      jw.EndObject();
    }
    jw.EndArray();
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "Pattern \"" << args.positional[0] << "\" matches (" << (end - start)
      << (has_more ? "+" : "") << "):\n";
  for (size_t i = start; i < end; ++i) {
    const auto& m = matches[i];
    const auto fn_idx = pdata.FindIndexContaining(m.rva);
    out << "  " << base::FormatRva(m.rva) << "  [" << m.section << "]  in "
        << FormatFuncLabel(pdata, fn_idx.value_or(analysis::kNoFunction))
        << "\n";
  }
  if (has_more) {
    out << "... more matches exist (increase --limit or use --offset)\n";
  }
  return 0;
}

int CmdBytes(Session& session, const ParsedArgs& args, std::ostream& out,
             std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: bytes requires <rva> [len]\n";
    return 1;
  }
  const auto rva =
      base::ParseRva(args.positional[0], session.image().image_base());
  if (!rva.has_value()) {
    err << "error: invalid RVA/VA: " << args.positional[0] << "\n";
    return 1;
  }

  size_t len = 64;
  if (args.positional.size() >= 2) {
    const auto parsed_len = base::ParseU64(args.positional[1]);
    if (!parsed_len.has_value()) {
      err << "error: invalid length: " << args.positional[1] << "\n";
      return 1;
    }
    len = static_cast<size_t>(*parsed_len);
  } else if (args.count.has_value()) {
    len = *args.count;
  }
  len = std::min<size_t>(len, 4096);

  const auto bytes = session.image().SliceAtRva(*rva, len);
  if (bytes.empty()) {
    err << "error: RVA " << base::FormatRva(*rva)
        << " is not mapped in raw PE sections.\n";
    return 1;
  }

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.FieldHex32("rva", *rva);
    jw.FieldUint("length", bytes.size());
    jw.Field("hex", base::FormatHexBytes(bytes));
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << base::FormatHexDump(bytes, *rva);
  return 0;
}

[[nodiscard]] const char* InferFieldTypeName(
    const analysis::ClassFieldAccess& f) noexcept {
  if (f.is_subobject && f.size == 0) {
    return "subobject";
  }
  if (f.is_float) {
    if (f.size == 4) return "float";
    if (f.size == 8) return "double";
    if (f.size == 16) return "__m128";
  }
  switch (f.size) {
    case 1:
      return "uint8_t";
    case 2:
      return "uint16_t";
    case 4:
      return "uint32_t";
    case 8:
      return "uint64_t / ptr";
    case 16:
      return "__m128i";
    default:
      return "unknown";
  }
}

int CmdContext(Session& session, const ParsedArgs& args, std::ostream& out,
               std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: context requires <rva>\n";
    return 1;
  }
  const auto rva =
      base::ParseRva(args.positional[0], session.image().image_base());
  if (!rva.has_value()) {
    err << "error: invalid RVA/VA: " << args.positional[0] << "\n";
    return 1;
  }

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  const auto ctx = idx.MakeAnnotationContext(session.image(), &session.symbols());
  const auto fn = analysis::AnalyzeFunction(ctx, idx.xrefs, *rva);
  const auto dis =
      analysis::DisassembleFunction(ctx, fn.begin_rva, args.max_insns);

  // Collect owning VTable slots (via pointer XREFs targeting function entry).
  std::vector<std::string> vtable_slots;
  for (const auto& inc : fn.incoming) {
    if (inc.type == analysis::XrefType::kPointer) {
      const std::string origin = FormatXrefOrigin(idx, inc, &session.symbols());
      if (origin != "<none>") {
        vtable_slots.push_back(origin);
      }
    }
  }

  const size_t xcap =
      (args.max_xrefs == 0) ? fn.incoming.size()
                            : std::min(fn.incoming.size(), args.max_xrefs);

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.FieldHex32("begin_rva", fn.begin_rva);
    jw.FieldHex32("end_rva", fn.end_rva);
    jw.FieldUint("size", fn.end_rva > fn.begin_rva ? (fn.end_rva - fn.begin_rva)
                                                   : 0U);
    jw.FieldBool("from_pdata", fn.from_pdata);
    jw.FieldUint("chunk_count", fn.chunk_count);

    if (fn.unwind.has_value()) {
      jw.Key("unwind");
      jw.BeginObject();
      jw.FieldUint("frame_size", fn.unwind->stack_frame_size);
      jw.FieldUint("prolog_size", fn.unwind->prolog_size);
      if (fn.unwind->handler_rva != 0) {
        jw.FieldHex32("handler_rva", fn.unwind->handler_rva);
      }
      jw.Key("saved_regs");
      jw.BeginArray();
      for (const auto& r : fn.unwind->saved_regs) {
        jw.String(r);
      }
      jw.EndArray();
      jw.EndObject();
    }

    if (!vtable_slots.empty()) {
      jw.Key("vtable_slots");
      jw.BeginArray();
      for (const auto& s : vtable_slots) {
        jw.String(s);
      }
      jw.EndArray();
    }

    jw.FieldUint("incoming_total", fn.incoming.size());
    jw.Key("incoming");
    jw.BeginArray();
    for (size_t i = 0; i < xcap; ++i) {
      const auto& inc = fn.incoming[i];
      jw.BeginObject();
      jw.FieldHex32("from_rva", inc.from_rva);
      jw.Field("type", analysis::XrefTypeName(inc.type));
      jw.Field("func", FormatXrefOrigin(idx, inc, &session.symbols()));
      if (inc.type == analysis::XrefType::kCall ||
          inc.type == analysis::XrefType::kJump) {
        const auto cargs = analysis::ExtractCallArgs(ctx, inc.from_rva);
        if (!cargs.Empty()) {
          jw.Key("args");
          jw.BeginObject();
          if (!cargs.rcx.empty()) jw.Field("rcx", cargs.rcx);
          if (!cargs.rdx.empty()) jw.Field("rdx", cargs.rdx);
          if (!cargs.r8.empty()) jw.Field("r8", cargs.r8);
          if (!cargs.r9.empty()) jw.Field("r9", cargs.r9);
          jw.EndObject();
        }
      }
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("callees");
    jw.BeginArray();
    for (uint32_t c : fn.callees) {
      jw.String(base::FormatRva(c));
    }
    jw.EndArray();

    jw.Key("indirect_calls");
    jw.BeginArray();
    for (const auto& ic : fn.indirect_calls) {
      jw.BeginObject();
      jw.FieldHex32("slot_rva", ic.slot_rva);
      if (!ic.section.empty()) {
        jw.Field("section", ic.section);
      }
      if (ic.initial_target_rva != 0) {
        jw.FieldHex32("initial_target_rva", ic.initial_target_rva);
      }
      jw.Key("writer_funcs");
      jw.BeginArray();
      for (uint32_t w : ic.writer_funcs) {
        jw.String(base::FormatRva(w));
      }
      jw.EndArray();
      if (!ic.writer_targets.empty()) {
        jw.Key("writer_targets");
        jw.BeginArray();
        for (uint32_t wt : ic.writer_targets) {
          jw.String(base::FormatRva(wt));
        }
        jw.EndArray();
      }
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("imports");
    jw.BeginArray();
    for (const auto& imp : fn.imports) {
      jw.String(imp);
    }
    jw.EndArray();

    jw.Key("vtables");
    jw.BeginArray();
    for (const auto& [vrva, vname] : fn.vtables) {
      jw.BeginObject();
      jw.FieldHex32("rva", vrva);
      jw.Field("name", vname);
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("strings");
    jw.BeginArray();
    for (const auto& [srva, stext] : fn.strings) {
      jw.BeginObject();
      jw.FieldHex32("rva", srva);
      jw.Field("text", stext);
      jw.EndObject();
    }
    jw.EndArray();

    jw.FieldBool("disasm_truncated", dis.truncated);
    WriteDisasmPaginationStatus(jw, dis, args.max_insns);
    jw.Key("instructions");
    jw.BeginArray();
    for (const auto& ins : dis.instructions) {
      jw.BeginObject();
      jw.FieldHex32("rva", ins.rva);
      if (ins.is_branch_target) {
        jw.FieldBool("branch_target", true);
      }
      jw.Field("text", ins.text);
      if (ins.target_rva.has_value()) {
        jw.FieldHex32("target_rva", *ins.target_rva);
      }
      if (!ins.comment.empty()) {
        jw.Field("comment", ins.comment);
      }
      jw.EndObject();
    }
    jw.EndArray();

    if (!dis.jump_tables.empty()) {
      jw.Key("jump_tables");
      jw.BeginArray();
      for (const auto& jt : dis.jump_tables) {
        jw.BeginObject();
        jw.FieldHex32("jmp_rva", jt.jmp_rva);
        jw.FieldHex32("table_rva", jt.table_rva);
        jw.Key("targets");
        jw.BeginArray();
        for (uint32_t t : jt.targets) {
          jw.String(base::FormatRva(t));
        }
        jw.EndArray();
        jw.EndObject();
      }
      jw.EndArray();
    }

    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  // Compact text bundle.
  out << "=== Context " << FormatRvaLabel(fn.begin_rva, &session.symbols())
      << " ["
      << base::FormatRva(fn.begin_rva) << " .. " << base::FormatRva(fn.end_rva)
      << "] ===\n";
  if (!vtable_slots.empty()) {
    out << "VTable Slots: ";
    for (size_t i = 0; i < vtable_slots.size(); ++i) {
      if (i > 0) out << ", ";
      out << vtable_slots[i];
    }
    out << "\n";
  }
  out << "Incoming (" << fn.incoming.size() << ", showing " << xcap << "):\n";
  for (size_t i = 0; i < xcap; ++i) {
    const auto& inc = fn.incoming[i];
    out << "  [" << analysis::XrefTypeName(inc.type) << "] "
        << base::FormatRva(inc.from_rva) << " in "
        << FormatXrefOrigin(idx, inc, &session.symbols());
    if (inc.type == analysis::XrefType::kCall ||
        inc.type == analysis::XrefType::kJump) {
      const auto cargs = analysis::ExtractCallArgs(ctx, inc.from_rva);
      if (!cargs.Empty()) {
        out << "  (" << cargs.FormatCompact() << ")";
      }
    }
    out << "\n";
  }
  if (!fn.strings.empty()) {
    out << "Strings (" << fn.strings.size() << "):\n";
    for (const auto& [srva, stext] : fn.strings) {
      out << "  " << base::FormatRva(srva) << "  \"" << EscapeInline(stext)
          << "\"\n";
    }
  }
  if (!fn.indirect_calls.empty()) {
    out << "Indirect Calls (.data fn ptrs) (" << fn.indirect_calls.size()
        << "):\n";
    for (const auto& ic : fn.indirect_calls) {
      out << "  " << base::FormatRva(ic.slot_rva);
      if (!ic.section.empty()) {
        out << " [" << ic.section << "]";
      }
      if (ic.initial_target_rva != 0) {
        out << "  init=" << FormatRvaLabel(ic.initial_target_rva, &session.symbols())
            << " (" << base::FormatRva(ic.initial_target_rva) << ")";
      }
      if (!ic.writer_targets.empty()) {
        out << "  targets=[";
        const size_t tcap = std::min<size_t>(ic.writer_targets.size(), 6);
        for (size_t t = 0; t < tcap; ++t) {
          if (t > 0) out << ", ";
          out << FormatRvaLabel(ic.writer_targets[t], &session.symbols());
        }
        if (ic.writer_targets.size() > tcap) {
          out << ", ...";
        }
        out << "]";
      }
      if (!ic.writer_funcs.empty()) {
        out << "  writers=[";
        const size_t wcap = std::min<size_t>(ic.writer_funcs.size(), 6);
        for (size_t w = 0; w < wcap; ++w) {
          if (w > 0) out << ", ";
          out << FormatRvaLabel(ic.writer_funcs[w], &session.symbols());
        }
        if (ic.writer_funcs.size() > wcap) {
          out << ", ...";
        }
        out << "]";
      }
      out << "\n";
    }
  }
  out << "\nDisasm (" << dis.instructions.size() << " insns"
      << (dis.truncated ? ", truncated" : "") << "):\n";
  for (const auto& ins : dis.instructions) {
    if (ins.is_branch_target) {
      out << "loc_" << base::FormatRva(ins.rva).substr(2) << ":\n";
    }
    out << "  " << base::FormatRva(ins.rva) << "  " << std::left
        << std::setw(42) << ins.text;
    if (!ins.comment.empty()) {
      out << " ; " << ins.comment;
    }
    out << "\n";
  }
  return 0;
}

int CmdLayout(Session& session, const ParsedArgs& args, std::ostream& out,
              std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: layout requires <class_name_or_vtable_rva>\n";
    return 1;
  }

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  const std::string& query = args.positional[0];
  const analysis::RttiVtableEntry* target_vt = nullptr;

  if (const auto rva = base::ParseRva(query, session.image().image_base());
      rva.has_value()) {
    target_vt = analysis::FindVtableByRva(idx.vtables, *rva);
  }
  if (target_vt == nullptr) {
    // Prefer exact primary vtable (vtable_offset == 0) match, then substring.
    for (const auto& vt : idx.vtables) {
      if (base::GlobMatch(query, vt.name, args.icase) &&
          vt.vtable_offset == 0) {
        target_vt = &vt;
        break;
      }
    }
    if (target_vt == nullptr) {
      for (const auto& vt : idx.vtables) {
        if (base::ContainsSubstring(vt.name, query, args.icase) &&
            vt.vtable_offset == 0) {
          target_vt = &vt;
          break;
        }
      }
    }
    if (target_vt == nullptr) {
      for (const auto& vt : idx.vtables) {
        if (base::ContainsSubstring(vt.name, query, args.icase)) {
          target_vt = &vt;
          break;
        }
      }
    }
  }

  if (target_vt == nullptr) {
    err << "error: no RTTI VTable found matching '" << query << "'\n";
    return 1;
  }

  const auto ctx = idx.MakeAnnotationContext(session.image(), &session.symbols());
  const size_t max_methods = args.count.value_or(64);
  const auto layout =
      analysis::AnalyzeClassLayout(ctx, idx.xrefs, *target_vt, max_methods);

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.Field("class_name", layout.class_name);
    jw.FieldHex32("vtable_rva", layout.vtable_rva);
    jw.FieldHex32("vtable_offset", layout.vtable_offset);
    jw.FieldUint("analyzed_methods", layout.analyzed_methods.size());

    jw.Key("base_classes");
    jw.BeginArray();
    for (const auto& b : layout.base_classes) {
      jw.BeginObject();
      jw.Field("name", b.name);
      jw.FieldInt("mdisp", b.mdisp);
      jw.FieldInt("pdisp", b.pdisp);
      jw.FieldInt("vdisp", b.vdisp);
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("constructors");
    jw.BeginArray();
    for (uint32_t c : layout.constructors) {
      jw.String(base::FormatRva(c));
    }
    jw.EndArray();

    jw.Key("fields");
    jw.BeginArray();
    for (const auto& f : layout.fields) {
      jw.BeginObject();
      jw.FieldHex32("offset", static_cast<uint32_t>(f.offset));
      jw.FieldUint("size", f.size);
      jw.Field("type", InferFieldTypeName(f));
      jw.FieldBool("read", f.is_read);
      jw.FieldBool("write", f.is_write);
      jw.FieldBool("subobject", f.is_subobject);
      jw.Key("methods");
      jw.BeginArray();
      for (uint32_t m : f.methods) {
        jw.String(base::FormatRva(m));
      }
      jw.EndArray();
      jw.EndObject();
    }
    jw.EndArray();
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "Class Layout: " << layout.class_name
      << "  (VTable=" << base::FormatRva(layout.vtable_rva)
      << ", analyzed_methods=" << layout.analyzed_methods.size() << ")\n";
  if (!layout.base_classes.empty()) {
    out << "  Bases:\n";
    for (const auto& bc : layout.base_classes) {
      out << "    +0x" << std::hex << std::uppercase << std::setw(4)
          << std::setfill('0') << bc.mdisp << std::dec << std::setfill(' ')
          << "  " << bc.name << "\n";
    }
  }
  if (!layout.constructors.empty()) {
    out << "  Constructors/VTable-Writers (" << layout.constructors.size()
        << "): ";
    for (size_t i = 0; i < std::min<size_t>(layout.constructors.size(), 8);
         ++i) {
      if (i > 0) out << ", ";
      out << "sub_" << base::FormatRva(layout.constructors[i]).substr(2);
    }
    out << "\n";
  }

  out << "  Fields (" << layout.fields.size() << "):\n";
  for (const auto& f : layout.fields) {
    std::string rw;
    if (f.is_read) rw.push_back('R');
    if (f.is_write) rw.push_back('W');
    if (f.is_subobject) rw.append(rw.empty() ? "ADDR" : "/ADDR");
    if (rw.empty()) rw = "-";
    char line[160];
    std::snprintf(line, sizeof(line), "    +0x%04X  %2uB  %-14s  %-7s",
                  static_cast<unsigned>(f.offset),
                  static_cast<unsigned>(f.size), InferFieldTypeName(f),
                  rw.c_str());
    out << line;
    if (!f.methods.empty()) {
      out << "  // ";
      for (size_t i = 0; i < f.methods.size(); ++i) {
        if (i > 0) out << ", ";
        out << "sub_" << base::FormatRva(f.methods[i]).substr(2);
      }
    }
    out << "\n";
  }
  return 0;
}

int CmdDiff(Session& session, const ParsedArgs& args, std::ostream& out,
            std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: diff requires <new_exe>\n";
    return 1;
  }

  std::string open_err;
  auto new_session = Session::Open(args.positional[0], &open_err);
  if (!new_session.has_value()) {
    err << "error: failed to open second binary: " << open_err << "\n";
    return 1;
  }

  std::string warn1;
  std::string warn2;
  const auto opts = MakeIndexOptions(args);
  session.EnsureIndex(opts, &warn1);
  new_session->EnsureIndex(opts, &warn2);
  if (!warn1.empty()) err << "[warn] " << warn1 << "\n";
  if (!warn2.empty()) err << "[warn] " << warn2 << "\n";

  const auto& old_idx = session.index();
  const auto& new_idx = new_session->index();
  const auto diff = analysis::DiffIndices(old_idx.vtables, new_idx.vtables,
                                          old_idx.strings, new_idx.strings);

  const size_t cap = (args.limit == 0) ? 1000000 : args.limit;

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.Field("old_exe", session.target_path());
    jw.Field("new_exe", new_session->target_path());
    jw.FieldUint("old_vtables", diff.old_vtables_total);
    jw.FieldUint("new_vtables", diff.new_vtables_total);
    jw.FieldUint("added_vtables_count", diff.added_vtables.size());
    jw.FieldUint("removed_vtables_count", diff.removed_vtables.size());
    jw.FieldUint("changed_slot_vtables_count", diff.changed_slot_vtables.size());
    jw.FieldUint("added_strings_count", diff.added_strings.size());
    jw.FieldUint("removed_strings_count", diff.removed_strings.size());

    auto write_vt_list = [&](const char* key,
                             const std::vector<analysis::VtableDiffEntry>& v) {
      const auto [s, e] = SliceWindow(v.size(), args.offset, args.limit);
      jw.Key(key);
      jw.BeginArray();
      for (size_t i = s; i < e; ++i) {
        const auto& item = v[i];
        jw.BeginObject();
        jw.Field("name", item.name);
        jw.FieldHex32("vtable_offset", item.vtable_offset);
        if (item.old_vtable_rva != 0)
          jw.FieldHex32("old_vtable_rva", item.old_vtable_rva);
        if (item.new_vtable_rva != 0)
          jw.FieldHex32("new_vtable_rva", item.new_vtable_rva);
        jw.FieldUint("old_slots", item.old_slot_count);
        jw.FieldUint("new_slots", item.new_slot_count);
        jw.EndObject();
      }
      jw.EndArray();
    };
    write_vt_list("changed_slot_vtables", diff.changed_slot_vtables);
    write_vt_list("added_vtables", diff.added_vtables);
    write_vt_list("removed_vtables", diff.removed_vtables);

    auto write_str_list = [&](const char* key,
                              const std::vector<std::string>& v) {
      const auto [s, e] = SliceWindow(v.size(), args.offset, args.limit);
      jw.Key(key);
      jw.BeginArray();
      for (size_t i = s; i < e; ++i) {
        jw.String(v[i]);
      }
      jw.EndArray();
    };
    write_str_list("added_strings", diff.added_strings);
    write_str_list("removed_strings", diff.removed_strings);

    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "Diff:\n"
      << "  Old: " << session.target_path() << " (vtables="
      << diff.old_vtables_total << ", strings=" << diff.old_strings_total
      << ")\n"
      << "  New: " << new_session->target_path() << " (vtables="
      << diff.new_vtables_total << ", strings=" << diff.new_strings_total
      << ")\n\n";

  out << "Changed VTable Slot Counts (" << diff.changed_slot_vtables.size()
      << "):\n";
  for (size_t i = 0; i < std::min(diff.changed_slot_vtables.size(), cap); ++i) {
    const auto& v = diff.changed_slot_vtables[i];
    out << "  " << v.name;
    if (v.vtable_offset != 0) {
      out << " [+0x" << std::hex << std::uppercase << v.vtable_offset
          << std::dec << "]";
    }
    out << "  slots: " << v.old_slot_count << " -> " << v.new_slot_count
        << "  (" << base::FormatRva(v.old_vtable_rva) << " -> "
        << base::FormatRva(v.new_vtable_rva) << ")\n";
  }

  out << "\nAdded VTables (" << diff.added_vtables.size() << "):\n";
  for (size_t i = 0; i < std::min(diff.added_vtables.size(), cap); ++i) {
    const auto& v = diff.added_vtables[i];
    out << "  + " << v.name << "  (" << base::FormatRva(v.new_vtable_rva)
        << ", slots=" << v.new_slot_count << ")\n";
  }

  out << "\nRemoved VTables (" << diff.removed_vtables.size() << "):\n";
  for (size_t i = 0; i < std::min(diff.removed_vtables.size(), cap); ++i) {
    const auto& v = diff.removed_vtables[i];
    out << "  - " << v.name << "  (" << base::FormatRva(v.old_vtable_rva)
        << ", slots=" << v.old_slot_count << ")\n";
  }

  out << "\nAdded Strings (" << diff.added_strings.size() << "):\n";
  for (size_t i = 0; i < std::min(diff.added_strings.size(), cap); ++i) {
    out << "  + \"" << EscapeInline(diff.added_strings[i]) << "\"\n";
  }

  out << "\nRemoved Strings (" << diff.removed_strings.size() << "):\n";
  for (size_t i = 0; i < std::min(diff.removed_strings.size(), cap); ++i) {
    out << "  - \"" << EscapeInline(diff.removed_strings[i]) << "\"\n";
  }
  return 0;
}

void WriteCallGraphNodeJson(
    base::JsonWriter& jw, const analysis::CallGraphNode& node,
    const std::unordered_map<uint32_t, std::string>* symbols) {
  jw.BeginObject();
  jw.FieldHex32("rva", node.rva);
  if (symbols != nullptr) {
    if (const auto it = symbols->find(node.rva); it != symbols->end()) {
      jw.Field("name", it->second);
    }
  }
  jw.FieldUint("size", node.size);
  jw.FieldBool("from_pdata", node.from_pdata);
  jw.FieldUint("incoming_xrefs", node.incoming_xrefs);
  jw.FieldUint("total_callees", node.total_callees);
  if (node.filtered_callees > 0) {
    jw.FieldUint("filtered_callees", node.filtered_callees);
  }
  if (node.is_cycle) {
    jw.FieldBool("cycle", true);
  }
  if (node.already_expanded) {
    jw.FieldBool("already_expanded", true);
  }
  if (node.truncated_by_depth) {
    jw.FieldBool("truncated_by_depth", true);
  }
  if (node.truncated_by_limit) {
    jw.FieldBool("truncated_by_limit", true);
  }
  if (!node.vtables.empty()) {
    jw.Key("vtables");
    jw.BeginArray();
    for (const auto& vt : node.vtables) {
      jw.String(vt);
    }
    jw.EndArray();
  }
  if (!node.strings.empty()) {
    jw.Key("strings");
    jw.BeginArray();
    for (const auto& s : node.strings) {
      jw.String(s);
    }
    jw.EndArray();
  }
  jw.Key("children");
  jw.BeginArray();
  for (const auto& child : node.children) {
    WriteCallGraphNodeJson(jw, child, symbols);
  }
  jw.EndArray();
  jw.EndObject();
}

void PrintCallGraphNodeText(
    std::ostream& out, const analysis::CallGraphNode& node,
    const std::string& prefix, bool is_root, bool is_last,
    const std::unordered_map<uint32_t, std::string>* symbols) {
  if (!is_root) {
    out << prefix << (is_last ? "`-- " : "|-- ");
  }
  out << FormatRvaLabel(node.rva, symbols) << " ["
      << base::FormatRva(node.rva) << ", " << node.size << "B"
      << (node.from_pdata ? "" : "?") << ", xrefs=" << node.incoming_xrefs
      << "]";
  if (node.is_cycle) {
    out << "  <cycle>";
  } else if (node.already_expanded) {
    out << "  <already shown>";
  } else if (node.truncated_by_depth && node.total_callees > 0) {
    out << "  (+" << node.total_callees << " callees)";
  }
  if (!node.vtables.empty()) {
    out << "  vt=[";
    for (size_t i = 0; i < node.vtables.size(); ++i) {
      if (i > 0) out << ", ";
      out << node.vtables[i];
    }
    out << "]";
  }
  if (!node.strings.empty()) {
    out << "  str=[";
    for (size_t i = 0; i < node.strings.size(); ++i) {
      if (i > 0) out << ", ";
      out << "\"" << EscapeInline(node.strings[i], 48) << "\"";
    }
    out << "]";
  }
  out << "\n";

  const std::string next_prefix =
      is_root ? "" : (prefix + (is_last ? "    " : "|   "));
  for (size_t i = 0; i < node.children.size(); ++i) {
    PrintCallGraphNodeText(out, node.children[i], next_prefix,
                           /*is_root=*/false,
                           /*is_last=*/i + 1 == node.children.size() &&
                               !node.truncated_by_limit,
                           symbols);
  }
  if (node.truncated_by_limit) {
    out << next_prefix << "`-- ... (truncated; " << node.total_callees
        << " total callees)\n";
  }
}

int CmdSig(Session& session, const ParsedArgs& args, std::ostream& out,
           std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: sig requires <rva>\n";
    return 1;
  }
  const auto rva =
      base::ParseRva(args.positional[0], session.image().image_base());
  if (!rva.has_value()) {
    err << "error: invalid RVA/VA: " << args.positional[0] << "\n";
    return 1;
  }

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  const auto ctx = idx.MakeAnnotationContext(session.image(), &session.symbols());
  const auto sig = analysis::AnalyzeFunctionSignature(ctx, idx.xrefs, *rva);

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.FieldHex32("begin_rva", sig.begin_rva);
    jw.FieldHex32("end_rva", sig.end_rva);
    jw.Field("signature", sig.formatted_signature);

    jw.Key("args");
    jw.BeginArray();
    for (const auto& a : sig.args) {
      jw.BeginObject();
      jw.FieldInt("slot", a.slot_index);
      jw.Field("location", a.location);
      jw.Field("canonical_reg", a.canonical_reg);
      jw.FieldUint("width_bits", a.width_bits);
      jw.FieldBool("is_float", a.is_float);
      jw.FieldBool("is_pointer", a.is_pointer);
      jw.FieldBool("read_in_callee", a.read_in_callee);
      jw.Field("inferred_type", a.inferred_type);
      jw.FieldUint("callsites_checked", a.callsites_checked);
      jw.FieldUint("callsites_populated", a.callsites_populated);
      if (!a.callsite_samples.empty()) {
        jw.Key("callsite_samples");
        jw.BeginArray();
        for (const auto& s : a.callsite_samples) {
          jw.String(s);
        }
        jw.EndArray();
      }
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("return");
    jw.BeginObject();
    jw.Field("reg", sig.ret.reg);
    jw.FieldUint("width_bits", sig.ret.width_bits);
    jw.FieldBool("is_float", sig.ret.is_float);
    jw.Field("inferred_type", sig.ret.inferred_type);
    jw.Field("evidence", sig.ret.evidence);
    jw.EndObject();

    jw.Key("safetyhook");
    jw.BeginObject();
    jw.FieldBool("has_pdata", sig.safetyhook.has_pdata);
    jw.FieldUint("function_size", sig.safetyhook.function_size);
    jw.FieldUint("chunk_count", sig.safetyhook.chunk_count);
    jw.FieldUint("prologue_decoded_bytes",
                 sig.safetyhook.prologue_decoded_bytes);
    jw.FieldBool("safe_14b_inline", sig.safetyhook.safe_14b_inline);
    jw.FieldBool("has_rip_relative_in_14b",
                 sig.safetyhook.has_rip_relative_in_14b);
    jw.FieldBool("is_thunk", sig.safetyhook.is_thunk);
    if (sig.safetyhook.thunk_to != 0) {
      jw.FieldHex32("thunk_to", sig.safetyhook.thunk_to);
    }
    jw.Key("warnings");
    jw.BeginArray();
    for (const auto& w : sig.safetyhook.warnings) {
      jw.String(w);
    }
    jw.EndArray();
    jw.EndObject();

    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "Signature: " << sig.formatted_signature << "\n";
  out << "  Bounds:    [" << base::FormatRva(sig.begin_rva) << " .. "
      << base::FormatRva(sig.end_rva) << "]  size="
      << sig.safetyhook.function_size << "B"
      << (sig.safetyhook.has_pdata ? " (.pdata)" : " (no .pdata)") << "\n";

  out << "  Inputs (" << sig.args.size() << "):\n";
  for (const auto& a : sig.args) {
    char line[160];
    std::snprintf(line, sizeof(line), "    [%d] %-12s  %3u-bit  %-18s",
                  a.slot_index, a.location.c_str(), a.width_bits,
                  a.inferred_type.c_str());
    out << line;
    if (a.callsites_checked > 0) {
      out << "  callsites=" << a.callsites_populated << "/"
          << a.callsites_checked;
      if (!a.callsite_samples.empty()) {
        out << " [";
        for (size_t i = 0; i < a.callsite_samples.size(); ++i) {
          if (i > 0) out << ", ";
          out << a.callsite_samples[i];
        }
        out << "]";
      }
    }
    out << "\n";
  }

  out << "  Return:    " << sig.ret.inferred_type << " (reg=" << sig.ret.reg
      << "; " << sig.ret.evidence << ")\n";

  out << "  SafetyHook 14B Inline: "
      << (sig.safetyhook.safe_14b_inline ? "SAFE" : "UNSAFE")
      << " (decoded=" << sig.safetyhook.prologue_decoded_bytes << "B"
      << (sig.safetyhook.has_rip_relative_in_14b ? ", rip-rel in 14B" : "")
      << ")\n";
  if (sig.safetyhook.is_thunk) {
    out << "  Thunk:     YES -> thunk_to: "
        << base::FormatRva(sig.safetyhook.thunk_to) << "\n";
  }
  for (const auto& w : sig.safetyhook.warnings) {
    out << "  [!] " << w << "\n";
  }
  return 0;
}

int CmdCallGraph(Session& session, const ParsedArgs& args, std::ostream& out,
                 std::ostream& err) {
  if (args.positional.empty()) {
    err << "error: callgraph requires <rva>\n";
    return 1;
  }
  const auto rva =
      base::ParseRva(args.positional[0], session.image().image_base());
  if (!rva.has_value()) {
    err << "error: invalid RVA/VA: " << args.positional[0] << "\n";
    return 1;
  }

  std::string warn;
  session.EnsureIndex(MakeIndexOptions(args), &warn);
  if (!warn.empty()) {
    err << "[warn] " << warn << "\n";
  }

  const auto& idx = session.index();
  const auto ctx = idx.MakeAnnotationContext(session.image(), &session.symbols());
  analysis::CallGraphOptions opts;
  opts.max_depth = args.depth;
  opts.min_size = args.min_size;
  if (args.limit > 0) {
    opts.max_children_per_node = args.limit;
  }
  const auto root = analysis::BuildCallGraph(ctx, idx.xrefs, *rva, opts);

  if (args.json) {
    const bool partial = CallGraphHasTruncation(root);
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.FieldHex32("root_rva", root.rva);
    jw.FieldUint("depth", opts.max_depth);
    jw.FieldUint("min_size", opts.min_size);
    jw.Field("status", partial ? "partial" : "complete");
    if (partial) {
      jw.Key("next_call");
      jw.BeginObject();
      jw.Field("command", "callgraph");
      jw.FieldHex32("rva", root.rva);
      jw.FieldUint("depth", opts.max_depth + 1);
      jw.FieldUint("min_size", opts.min_size);
      jw.EndObject();
    }
    jw.Key("tree");
    WriteCallGraphNodeJson(jw, root, &session.symbols());
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "CallGraph (depth=" << opts.max_depth
      << ", min_size=" << opts.min_size << "B):\n";
  PrintCallGraphNodeText(out, root, "", /*is_root=*/true, /*is_last=*/true,
                         &session.symbols());
  return 0;
}

int CmdSym(Session& session, const ParsedArgs& args, std::ostream& out,
           std::ostream& err) {
  const std::string sub =
      args.positional.empty() ? "list" : args.positional[0];

  if (sub == "list") {
    std::vector<std::pair<uint32_t, std::string>> sorted(
        session.symbols().begin(), session.symbols().end());
    std::sort(sorted.begin(), sorted.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });

    if (args.json) {
      base::JsonWriter jw(true);
      jw.BeginObject();
      jw.Field("symbols_path", session.symbols_path());
      jw.FieldUint("total", sorted.size());
      jw.Key("symbols");
      jw.BeginArray();
      for (const auto& [rva, name] : sorted) {
        jw.BeginObject();
        jw.FieldHex32("rva", rva);
        jw.Field("name", name);
        jw.EndObject();
      }
      jw.EndArray();
      jw.EndObject();
      out << jw.TakeString();
      return 0;
    }

    out << "User Symbols (" << sorted.size() << ") [" << session.symbols_path()
        << "]:\n";
    for (const auto& [rva, name] : sorted) {
      out << "  " << base::FormatRva(rva) << "  " << name << "\n";
    }
    return 0;
  }

  if (sub == "set") {
    if (args.positional.size() < 3) {
      err << "error: sym set requires <rva> <name>\n";
      return 1;
    }
    const auto rva =
        base::ParseRva(args.positional[1], session.image().image_base());
    if (!rva.has_value()) {
      err << "error: invalid RVA/VA: " << args.positional[1] << "\n";
      return 1;
    }
    const std::string& name = args.positional[2];
    session.mutable_symbols()[*rva] = name;
    std::string save_err;
    if (!session.SaveSymbols(&save_err)) {
      err << "error: failed to save symbols: " << save_err << "\n";
      return 1;
    }
    if (args.json) {
      base::JsonWriter jw(true);
      jw.BeginObject();
      jw.Field("action", "set");
      jw.FieldHex32("rva", *rva);
      jw.Field("name", name);
      jw.Field("symbols_path", session.symbols_path());
      jw.EndObject();
      out << jw.TakeString();
      return 0;
    }
    out << "Set symbol " << base::FormatRva(*rva) << " = " << name << "\n";
    return 0;
  }

  if (sub == "del" || sub == "delete" || sub == "rm") {
    if (args.positional.size() < 2) {
      err << "error: sym del requires <rva>\n";
      return 1;
    }
    const auto rva =
        base::ParseRva(args.positional[1], session.image().image_base());
    if (!rva.has_value()) {
      err << "error: invalid RVA/VA: " << args.positional[1] << "\n";
      return 1;
    }
    const bool erased = session.mutable_symbols().erase(*rva) > 0;
    std::string save_err;
    if (!session.SaveSymbols(&save_err)) {
      err << "error: failed to save symbols: " << save_err << "\n";
      return 1;
    }
    if (args.json) {
      base::JsonWriter jw(true);
      jw.BeginObject();
      jw.Field("action", "del");
      jw.FieldHex32("rva", *rva);
      jw.FieldBool("removed", erased);
      jw.EndObject();
      out << jw.TakeString();
      return 0;
    }
    out << (erased ? "Removed symbol " : "No symbol found at ")
        << base::FormatRva(*rva) << "\n";
    return 0;
  }

  if (sub == "clear") {
    const size_t count = session.symbols().size();
    session.mutable_symbols().clear();
    std::string save_err;
    if (!session.SaveSymbols(&save_err)) {
      err << "error: failed to save symbols: " << save_err << "\n";
      return 1;
    }
    if (args.json) {
      base::JsonWriter jw(true);
      jw.BeginObject();
      jw.Field("action", "clear");
      jw.FieldUint("removed_count", count);
      jw.EndObject();
      out << jw.TakeString();
      return 0;
    }
    out << "Cleared " << count << " symbols.\n";
    return 0;
  }

  err << "error: unknown sym subcommand '" << sub
      << "' (expected list|set|del|clear)\n";
  return 1;
}

}  // namespace

std::optional<Session> Session::Open(std::string_view target_exe_path,
                                     std::string* error_out) {
  std::string err;
  auto mapped = base::MappedFile::Open(target_exe_path, &err);
  if (!mapped.has_value()) {
    if (error_out != nullptr) {
      *error_out = err;
    }
    return std::nullopt;
  }

  auto img = pe::PeImage::Parse(mapped->bytes(), &err);
  if (!img.has_value()) {
    if (error_out != nullptr) {
      *error_out = err;
    }
    return std::nullopt;
  }

  Session session;
  session.target_path_ = std::string(target_exe_path);
  session.file_ = std::move(*mapped);
  session.image_ = std::move(*img);
  return session;
}

void Session::EnsureIndex(const cache::IndexOptions& options,
                          std::string* warning_out) {
  if (index_.has_value() && !options.force_rebuild) {
    return;
  }
  index_ = cache::LoadOrBuildIndex(image_, target_path_, options, &timings_,
                                   &cache_path_, warning_out);
}

void Session::EnsureSymbols(std::string_view cache_dir_override,
                            std::string_view symbols_path_override,
                            std::string* warning_out) {
  const std::string resolved = cache::ResolveSymbolsFilePath(
      image_, target_path_, cache_dir_override, symbols_path_override);
  if (symbols_loaded_ && resolved == symbols_path_) {
    return;
  }
  symbols_path_ = resolved;
  symbols_ = cache::LoadSymbols(symbols_path_, warning_out);
  symbols_loaded_ = true;
}

bool Session::SaveSymbols(std::string* error_out) const {
  return cache::SaveSymbols(symbols_, symbols_path_, error_out);
}

int ExecuteCommand(Session& session, const ParsedArgs& args, std::ostream& out,
                   std::ostream& err) {
  if (args.help || args.command == "help") {
    out << UsageText();
    return 0;
  }
  std::string sym_warn;
  session.EnsureSymbols(args.cache_dir, args.symbols_path, &sym_warn);
  if (!sym_warn.empty()) {
    err << "[warn] " << sym_warn << "\n";
  }
  if (args.command == "sym" || args.command == "symbols") {
    return CmdSym(session, args, out, err);
  }
  if (args.command == "info") {
    return CmdInfo(session, args, out, err);
  }
  if (args.command == "index") {
    return CmdIndex(session, args, out, err);
  }
  if (args.command == "str" || args.command == "strings") {
    return CmdStr(session, args, out, err);
  }
  if (args.command == "rtti") {
    return CmdRtti(session, args, out, err);
  }
  if (args.command == "slots") {
    return CmdSlots(session, args, out, err);
  }
  if (args.command == "xrefs" || args.command == "xref") {
    return CmdXrefs(session, args, out, err);
  }
  if (args.command == "func" || args.command == "fn") {
    return CmdFunc(session, args, out, err);
  }
  if (args.command == "sig" || args.command == "signature") {
    return CmdSig(session, args, out, err);
  }
  if (args.command == "callgraph" || args.command == "cg") {
    return CmdCallGraph(session, args, out, err);
  }
  if (args.command == "disasm" || args.command == "dis") {
    return CmdDisasm(session, args, out, err);
  }
  if (args.command == "context" || args.command == "ctx") {
    return CmdContext(session, args, out, err);
  }
  if (args.command == "layout") {
    return CmdLayout(session, args, out, err);
  }
  if (args.command == "diff") {
    return CmdDiff(session, args, out, err);
  }
  if (args.command == "find" || args.command == "aob") {
    return CmdFind(session, args, out, err);
  }
  if (args.command == "bytes" || args.command == "hex") {
    return CmdBytes(session, args, out, err);
  }

  err << "error: unknown command '" << args.command << "'\n";
  return 1;
}


}  // namespace reclidra::cli
