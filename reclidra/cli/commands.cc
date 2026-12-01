#include "reclidra/cli/commands.h"

#include <algorithm>
#include <cstdio>
#include <iomanip>
#include <string>
#include <vector>

#include "reclidra/analysis/disassembler.h"
#include "reclidra/analysis/pattern_scanner.h"
#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/analysis/string_scanner.h"
#include "reclidra/analysis/xref_indexer.h"
#include "reclidra/base/glob.h"
#include "reclidra/base/hex.h"
#include "reclidra/base/json_writer.h"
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

[[nodiscard]] std::string FormatFuncLabel(const pe::PdataTable& pdata,
                                          uint32_t func_idx) {
  if (func_idx == analysis::kNoFunction ||
      func_idx >= pdata.functions().size()) {
    return "<none>";
  }
  return "sub_" + base::FormatRva(pdata.functions()[func_idx].begin_rva).substr(2);
}

[[nodiscard]] std::string FormatXrefOrigin(const cache::BinaryIndex& idx,
                                           const analysis::XrefRecord& ref) {
  if (ref.from_func_idx != analysis::kNoFunction &&
      ref.from_func_idx < idx.pdata.functions().size()) {
    return FormatFuncLabel(idx.pdata, ref.from_func_idx);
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
          jw.Field("func", FormatXrefOrigin(idx, refs[k]));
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
            << FormatXrefOrigin(idx, refs[k]) << "\n";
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
  std::vector<const analysis::RttiVtableEntry*> exact;
  std::vector<const analysis::RttiVtableEntry*> partial;
  for (const auto& vt : idx.vtables) {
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
  const auto ctx = idx.MakeAnnotationContext(session.image());

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.Field("pattern", pattern);
    jw.FieldUint("total", matches.size());
    jw.FieldUint("offset", start);
    jw.FieldUint("shown", end - start);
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
        jw.String(b);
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
        out << vt->base_classes[b];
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
  const auto ctx = idx.MakeAnnotationContext(session.image());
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

  if (args.json) {
    base::JsonWriter jw(true);
    jw.BeginObject();
    jw.FieldHex32("target_rva", *rva);
    jw.Field("type_filter", args.xref_type);
    jw.FieldUint("total", filtered.size());
    jw.FieldUint("offset", start);
    jw.FieldUint("shown", end - start);
    jw.Key("xrefs");
    jw.BeginArray();
    for (size_t i = start; i < end; ++i) {
      const auto& ref = filtered[i];
      jw.BeginObject();
      jw.FieldHex32("from_rva", ref.from_rva);
      jw.Field("type", analysis::XrefTypeName(ref.type));
      jw.Field("func", FormatXrefOrigin(idx, ref));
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
    std::snprintf(line, sizeof(line), "  [%-4s] %s  in %s\n",
                  analysis::XrefTypeName(ref.type),
                  base::FormatRva(ref.from_rva).c_str(),
                  FormatXrefOrigin(idx, ref).c_str());
    out << line;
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
  const auto ctx = idx.MakeAnnotationContext(session.image());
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

    jw.Key("incoming");
    jw.BeginArray();
    for (const auto& inc : fn.incoming) {
      jw.BeginObject();
      jw.FieldHex32("from_rva", inc.from_rva);
      jw.Field("type", analysis::XrefTypeName(inc.type));
      jw.Field("func", FormatXrefOrigin(idx, inc));
      jw.EndObject();
    }
    jw.EndArray();

    jw.Key("callees");
    jw.BeginArray();
    for (uint32_t c : fn.callees) {
      jw.String(base::FormatRva(c));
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

  out << "Function sub_" << base::FormatRva(fn.begin_rva).substr(2) << " ["
      << base::FormatRva(fn.begin_rva) << " .. " << base::FormatRva(fn.end_rva)
      << "]  size=" << size << "B"
      << (fn.from_pdata ? " (.pdata)" : " (no .pdata, estimated)") << "\n";

  const size_t cap = (args.limit == 0) ? 1000000 : args.limit;
  out << "  Incoming XREFs (" << fn.incoming.size() << "):\n";
  for (size_t i = 0; i < std::min(fn.incoming.size(), cap); ++i) {
    const auto& inc = fn.incoming[i];
    out << "    [" << analysis::XrefTypeName(inc.type) << "] "
        << base::FormatRva(inc.from_rva) << " in "
        << FormatXrefOrigin(idx, inc) << "\n";
  }

  out << "  Callees (" << fn.callees.size() << "):\n";
  for (size_t i = 0; i < std::min(fn.callees.size(), cap); ++i) {
    out << "    " << base::FormatRva(fn.callees[i]) << "\n";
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
  const auto ctx = idx.MakeAnnotationContext(session.image());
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
    jw.Key("instructions");
    jw.BeginArray();
    for (const auto& ins : res.instructions) {
      jw.BeginObject();
      jw.FieldHex32("rva", ins.rva);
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
    jw.EndObject();
    out << jw.TakeString();
    return 0;
  }

  out << "Disasm [" << base::FormatRva(res.start_rva) << " .. "
      << base::FormatRva(res.end_rva) << "] (" << res.instructions.size()
      << " insns" << (res.used_pdata ? ", .pdata" : "")
      << (res.truncated ? ", truncated" : "") << "):\n";

  for (const auto& ins : res.instructions) {
    out << "  " << base::FormatRva(ins.rva) << "  " << std::left
        << std::setw(24) << ins.bytes_hex << "  " << std::setw(42) << ins.text;
    if (!ins.comment.empty()) {
      out << " ; " << ins.comment;
    }
    out << "\n";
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

int ExecuteCommand(Session& session, const ParsedArgs& args, std::ostream& out,
                   std::ostream& err) {
  if (args.help || args.command == "help") {
    out << UsageText();
    return 0;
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
  if (args.command == "disasm" || args.command == "dis") {
    return CmdDisasm(session, args, out, err);
  }
  if (args.command == "find" || args.command == "sig") {
    return CmdFind(session, args, out, err);
  }
  if (args.command == "bytes" || args.command == "hex") {
    return CmdBytes(session, args, out, err);
  }

  err << "error: unknown command '" << args.command << "'\n";
  return 1;
}

}  // namespace reclidra::cli
