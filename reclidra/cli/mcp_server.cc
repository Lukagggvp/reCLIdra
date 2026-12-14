#include "reclidra/cli/mcp_server.h"

#include <sstream>
#include <string>
#include <string_view>

#include "reclidra/base/json_reader.h"
#include "reclidra/base/json_writer.h"

namespace reclidra::cli {
namespace {

void WriteJsonRpcId(base::JsonWriter& jw, const base::JsonValue* id) {
  jw.Key("id");
  if (id == nullptr || id->IsNull()) {
    jw.Null();
  } else if (id->IsInt()) {
    jw.Int(id->int_val);
  } else if (id->IsString()) {
    jw.String(id->str_val);
  } else {
    jw.Null();
  }
}

void SendError(std::ostream& out, const base::JsonValue* id, int code,
               std::string_view message) {
  base::JsonWriter jw(false);
  jw.BeginObject();
  jw.Field("jsonrpc", "2.0");
  WriteJsonRpcId(jw, id);
  jw.Key("error");
  jw.BeginObject();
  jw.FieldInt("code", code);
  jw.Field("message", message);
  jw.EndObject();
  jw.EndObject();
  out << jw.TakeString() << "\n" << std::flush;
}

struct PropSpec {
  const char* name;
  const char* type;
  const char* desc;
};

void WriteToolSchema(base::JsonWriter& jw, const char* name,
                     const char* description,
                     std::initializer_list<PropSpec> props,
                     std::initializer_list<const char*> required) {
  jw.BeginObject();
  jw.Field("name", name);
  jw.Field("description", description);
  jw.Key("inputSchema");
  jw.BeginObject();
  jw.Field("type", "object");
  jw.Key("properties");
  jw.BeginObject();
  for (const auto& p : props) {
    jw.Key(p.name);
    jw.BeginObject();
    jw.Field("type", p.type);
    jw.Field("description", p.desc);
    jw.EndObject();
  }
  jw.EndObject();
  if (required.size() > 0) {
    jw.Key("required");
    jw.BeginArray();
    for (const char* r : required) {
      jw.String(r);
    }
    jw.EndArray();
  }
  jw.EndObject();
  jw.EndObject();
}

void HandleToolsList(std::ostream& out, const base::JsonValue* id) {
  base::JsonWriter jw(false);
  jw.BeginObject();
  jw.Field("jsonrpc", "2.0");
  WriteJsonRpcId(jw, id);
  jw.Key("result");
  jw.BeginObject();
  jw.Key("tools");
  jw.BeginArray();

  WriteToolSchema(jw, "reclidra_info",
                  "PE headers, sections, PDB info, and index statistics.",
                  {{"json", "boolean", "Return JSON instead of compact text"}},
                  {});

  WriteToolSchema(
      jw, "reclidra_str",
      "Search ASCII/UTF-16 strings (substring or glob *).",
      {{"query", "string", "Substring or glob pattern"},
       {"icase", "boolean", "Case-insensitive"},
       {"xrefs", "boolean", "Include code XREFs"},
       {"limit", "integer", "Max results (default 50)"},
       {"offset", "integer", "Skip first N results"},
       {"json", "boolean", "Return JSON with pagination status"}},
      {"query"});

  WriteToolSchema(
      jw, "reclidra_rtti",
      "Search MSVC RTTI classes & VTables with optional base/exclude filters.",
      {{"pattern", "string", "Class name substring or glob (*)"},
       {"base", "string", "Filter by base class name in hierarchy"},
       {"exclude", "string", "Comma-separated exclude globs"},
       {"primary_only", "boolean", "Only primary VTables (vtable_offset == 0)"},
       {"icase", "boolean", "Case-insensitive"},
       {"slots", "boolean", "Preview VTable slots"},
       {"count", "integer", "Max preview slots"},
       {"limit", "integer", "Max results (default 50)"},
       {"offset", "integer", "Skip first N results"},
       {"json", "boolean", "Return JSON with pagination status"}},
      {"pattern"});

  WriteToolSchema(
      jw, "reclidra_slots", "Inspect VTable slots at vtable_rva.",
      {{"vtable_rva", "string", "Hex RVA or VA of VTable"},
       {"count", "integer", "Max slot count"},
       {"json", "boolean", "Return JSON"}},
      {"vtable_rva"});

  WriteToolSchema(
      jw, "reclidra_xrefs",
      "Find incoming XREFs to an RVA (optionally recovering x64 call args).",
      {{"rva", "string", "Target hex RVA or VA"},
       {"type", "string", "all|call|jmp|read|write|lea|data|ptr"},
       {"args", "boolean", "Recover rcx/rdx/r8/r9 call arguments"},
       {"limit", "integer", "Max results (default 50)"},
       {"offset", "integer", "Skip first N results"},
       {"json", "boolean", "Return JSON with pagination status"}},
      {"rva"});

  WriteToolSchema(
      jw, "reclidra_func",
      "Function summary: bounds, unwind, callers, callees, indirect .data "
      "calls, imports, strings, VTables.",
      {{"rva", "string", "Function hex RVA or VA"},
       {"limit", "integer", "Max list items"},
       {"json", "boolean", "Return JSON"}},
      {"rva"});

  WriteToolSchema(
      jw, "reclidra_sig",
      "Recover x64 ABI inputs/return value and SafetyHook 14B prologue / "
      "thunk safety.",
      {{"rva", "string", "Function hex RVA or VA"},
       {"json", "boolean", "Return JSON"}},
      {"rva"});

  WriteToolSchema(
      jw, "reclidra_callgraph",
      "Recursive call tree with .pdata sizes, XREF counts, VTables, strings.",
      {{"rva", "string", "Root function hex RVA or VA"},
       {"depth", "integer", "Max recursion depth (default 2)"},
       {"min_size", "integer", "Min callee size in bytes"},
       {"limit", "integer", "Max children per node"},
       {"json", "boolean", "Return JSON with status/next_call"}},
      {"rva"});

  WriteToolSchema(
      jw, "reclidra_disasm",
      "Annotated x64 disassembly with loc_ labels and switch jump tables.",
      {{"rva", "string", "Start hex RVA or VA"},
       {"count", "integer", "Fixed instruction count (overrides whole func)"},
       {"max_insns", "integer", "Cap for full-function disasm (default 400)"},
       {"json", "boolean", "Return JSON with status/next_call"}},
      {"rva"});

  WriteToolSchema(
      jw, "reclidra_context",
      "Unified function bundle: metadata, VTable slots, XREFs+args, indirect "
      "calls, disassembly.",
      {{"rva", "string", "Function hex RVA or VA"},
       {"max_insns", "integer", "Max instructions (default 400)"},
       {"max_xrefs", "integer", "Max incoming XREFs (default 25)"},
       {"json", "boolean", "Return JSON with status/next_call"}},
      {"rva"});

  WriteToolSchema(
      jw, "reclidra_layout",
      "Reconstruct C++ class fields from constructors & VTable methods.",
      {{"query", "string", "Class name or VTable RVA"},
       {"icase", "boolean", "Case-insensitive"},
       {"count", "integer", "Max methods to scan (default 64)"},
       {"json", "boolean", "Return JSON"}},
      {"query"});

  WriteToolSchema(
      jw, "reclidra_sym",
      "Manage persistent user symbol names (symbols.json) for RVAs.",
      {{"action", "string", "list|set|del|clear"},
       {"rva", "string", "Hex RVA (for set/del)"},
       {"name", "string", "Symbol name (for set)"},
       {"json", "boolean", "Return JSON"}},
      {"action"});

  jw.EndArray();
  jw.EndObject();
  jw.EndObject();
  out << jw.TakeString() << "\n" << std::flush;
}

void ApplyExcludeString(std::string_view raw,
                        std::vector<std::string>* out_globs) {
  size_t pos = 0;
  while (pos <= raw.size()) {
    const size_t comma = raw.find(',', pos);
    const size_t end = (comma == std::string_view::npos) ? raw.size() : comma;
    std::string_view part = raw.substr(pos, end - pos);
    while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) {
      part.remove_prefix(1);
    }
    while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) {
      part.remove_suffix(1);
    }
    if (!part.empty()) {
      out_globs->emplace_back(part);
    }
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
}

void HandleToolsCall(Session& session, const ParsedArgs& startup_args,
                     const base::JsonValue& req, const base::JsonValue* id,
                     std::ostream& out) {
  const auto* params = req.Find("params");
  if (params == nullptr || !params->IsObject()) {
    SendError(out, id, -32602, "Missing params object");
    return;
  }
  const auto tool_name_opt = params->GetString("name");
  if (!tool_name_opt.has_value()) {
    SendError(out, id, -32602, "Missing tool name");
    return;
  }
  const std::string_view tool_name = *tool_name_opt;
  const base::JsonValue empty_obj{.type = base::JsonType::kObject};
  const base::JsonValue* arg_obj = params->Find("arguments");
  if (arg_obj == nullptr || !arg_obj->IsObject()) {
    arg_obj = &empty_obj;
  }

  ParsedArgs cmd;
  cmd.target_exe = session.target_path();
  cmd.cache_dir = startup_args.cache_dir;
  cmd.symbols_path = startup_args.symbols_path;
  cmd.no_cache = startup_args.no_cache;

  if (const auto v = arg_obj->GetBool("json"); v.has_value()) cmd.json = *v;
  if (const auto v = arg_obj->GetBool("icase"); v.has_value()) cmd.icase = *v;
  if (const auto v = arg_obj->GetBool("xrefs"); v.has_value()) {
    cmd.show_xrefs = *v;
  }
  if (const auto v = arg_obj->GetBool("slots"); v.has_value()) {
    cmd.show_slots = *v;
  }
  if (const auto v = arg_obj->GetBool("args"); v.has_value()) {
    cmd.show_args = *v;
  }
  if (const auto v = arg_obj->GetBool("primary_only"); v.has_value()) {
    cmd.primary_only = *v;
  }
  if (const auto v = arg_obj->GetInt("limit"); v.has_value() && *v >= 0) {
    cmd.limit = static_cast<size_t>(*v);
  }
  if (const auto v = arg_obj->GetInt("offset"); v.has_value() && *v >= 0) {
    cmd.offset = static_cast<size_t>(*v);
  }
  if (const auto v = arg_obj->GetInt("count"); v.has_value() && *v >= 0) {
    cmd.count = static_cast<size_t>(*v);
  }
  if (const auto v = arg_obj->GetInt("max_insns"); v.has_value() && *v > 0) {
    cmd.max_insns = static_cast<size_t>(*v);
  }
  if (const auto v = arg_obj->GetInt("max_xrefs"); v.has_value() && *v >= 0) {
    cmd.max_xrefs = static_cast<size_t>(*v);
  }
  if (const auto v = arg_obj->GetInt("depth"); v.has_value() && *v >= 0) {
    cmd.depth = static_cast<size_t>(*v);
  }
  if (const auto v = arg_obj->GetInt("min_size"); v.has_value() && *v >= 0) {
    cmd.min_size = static_cast<uint32_t>(*v);
  }
  if (const auto v = arg_obj->GetString("type"); v.has_value()) {
    cmd.xref_type = std::string(*v);
  }
  if (const auto v = arg_obj->GetString("base"); v.has_value()) {
    cmd.base_filter = std::string(*v);
  }
  if (const auto v = arg_obj->GetString("exclude"); v.has_value()) {
    ApplyExcludeString(*v, &cmd.exclude_globs);
  }

  if (tool_name == "reclidra_info") {
    cmd.command = "info";
  } else if (tool_name == "reclidra_str") {
    cmd.command = "str";
    if (const auto q = arg_obj->GetString("query"); q.has_value()) {
      cmd.positional.emplace_back(*q);
    }
  } else if (tool_name == "reclidra_rtti") {
    cmd.command = "rtti";
    if (const auto p = arg_obj->GetString("pattern"); p.has_value()) {
      cmd.positional.emplace_back(*p);
    }
  } else if (tool_name == "reclidra_slots") {
    cmd.command = "slots";
    if (const auto r = arg_obj->GetString("vtable_rva"); r.has_value()) {
      cmd.positional.emplace_back(*r);
    }
  } else if (tool_name == "reclidra_xrefs") {
    cmd.command = "xrefs";
    if (const auto r = arg_obj->GetString("rva"); r.has_value()) {
      cmd.positional.emplace_back(*r);
    }
  } else if (tool_name == "reclidra_func") {
    cmd.command = "func";
    if (const auto r = arg_obj->GetString("rva"); r.has_value()) {
      cmd.positional.emplace_back(*r);
    }
  } else if (tool_name == "reclidra_sig") {
    cmd.command = "sig";
    if (const auto r = arg_obj->GetString("rva"); r.has_value()) {
      cmd.positional.emplace_back(*r);
    }
  } else if (tool_name == "reclidra_callgraph") {
    cmd.command = "callgraph";
    if (const auto r = arg_obj->GetString("rva"); r.has_value()) {
      cmd.positional.emplace_back(*r);
    }
  } else if (tool_name == "reclidra_disasm") {
    cmd.command = "disasm";
    if (const auto r = arg_obj->GetString("rva"); r.has_value()) {
      cmd.positional.emplace_back(*r);
    }
  } else if (tool_name == "reclidra_context") {
    cmd.command = "context";
    if (const auto r = arg_obj->GetString("rva"); r.has_value()) {
      cmd.positional.emplace_back(*r);
    }
  } else if (tool_name == "reclidra_layout") {
    cmd.command = "layout";
    if (const auto q = arg_obj->GetString("query"); q.has_value()) {
      cmd.positional.emplace_back(*q);
    }
  } else if (tool_name == "reclidra_sym") {
    cmd.command = "sym";
    if (const auto a = arg_obj->GetString("action"); a.has_value()) {
      cmd.positional.emplace_back(*a);
    }
    if (const auto r = arg_obj->GetString("rva"); r.has_value()) {
      cmd.positional.emplace_back(*r);
    }
    if (const auto n = arg_obj->GetString("name"); n.has_value()) {
      cmd.positional.emplace_back(*n);
    }
  } else {
    SendError(out, id, -32601, "Unknown tool: " + std::string(tool_name));
    return;
  }

  std::ostringstream cmd_out;
  std::ostringstream cmd_err;
  const int rc = ExecuteCommand(session, cmd, cmd_out, cmd_err);

  std::string text = cmd_out.str();
  if (rc != 0 && !cmd_err.str().empty()) {
    if (!text.empty()) {
      text.push_back('\n');
    }
    text.append(cmd_err.str());
  }

  base::JsonWriter jw(false);
  jw.BeginObject();
  jw.Field("jsonrpc", "2.0");
  WriteJsonRpcId(jw, id);
  jw.Key("result");
  jw.BeginObject();
  jw.Key("content");
  jw.BeginArray();
  jw.BeginObject();
  jw.Field("type", "text");
  jw.Field("text", text);
  jw.EndObject();
  jw.EndArray();
  jw.FieldBool("isError", rc != 0);
  jw.EndObject();
  jw.EndObject();
  out << jw.TakeString() << "\n" << std::flush;
}

}  // namespace

int RunMcpServer(Session& session, const ParsedArgs& startup_args,
                 std::istream& in, std::ostream& out, std::ostream& err) {
  std::string warn;
  session.EnsureIndex(
      cache::IndexOptions{
          .use_cache = !startup_args.no_cache,
          .force_rebuild = startup_args.rebuild,
          .cache_dir_override = startup_args.cache_dir,
      },
      &warn);
  if (!warn.empty()) {
    err << "[reclidra-mcp] warn: " << warn << "\n" << std::flush;
  }
  std::string sym_warn;
  session.EnsureSymbols(startup_args.cache_dir, startup_args.symbols_path,
                        &sym_warn);
  if (!sym_warn.empty()) {
    err << "[reclidra-mcp] warn: " << sym_warn << "\n" << std::flush;
  }

  err << "[reclidra-mcp] ready: " << session.target_path()
      << " (funcs=" << session.index().pdata.functions().size()
      << ", vtables=" << session.index().vtables.size()
      << ", symbols=" << session.symbols().size() << ")\n"
      << std::flush;

  std::string line;
  while (std::getline(in, line)) {
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }

    std::string parse_err;
    const auto req = base::ParseJson(line, &parse_err);
    if (!req.has_value() || !req->IsObject()) {
      SendError(out, nullptr, -32700, "Parse error: " + parse_err);
      continue;
    }

    const auto* id = req->Find("id");
    const auto method_opt = req->GetString("method");
    if (!method_opt.has_value()) {
      if (id != nullptr) {
        SendError(out, id, -32600, "Missing method field");
      }
      continue;
    }
    const std::string_view method = *method_opt;

    if (method == "notifications/initialized" ||
        method == "notifications/cancelled") {
      continue;
    }

    if (method == "initialize") {
      std::string proto = "2024-11-05";
      if (const auto* params = req->Find("params");
          params != nullptr && params->IsObject()) {
        if (const auto pv = params->GetString("protocolVersion");
            pv.has_value()) {
          proto = std::string(*pv);
        }
      }
      base::JsonWriter jw(false);
      jw.BeginObject();
      jw.Field("jsonrpc", "2.0");
      WriteJsonRpcId(jw, id);
      jw.Key("result");
      jw.BeginObject();
      jw.Field("protocolVersion", proto);
      jw.Key("capabilities");
      jw.BeginObject();
      jw.Key("tools");
      jw.BeginObject();
      jw.EndObject();
      jw.EndObject();
      jw.Key("serverInfo");
      jw.BeginObject();
      jw.Field("name", "reCLIdra");
      jw.Field("version", "0.2.0");
      jw.EndObject();
      jw.EndObject();
      jw.EndObject();
      out << jw.TakeString() << "\n" << std::flush;
      continue;
    }

    if (method == "ping") {
      base::JsonWriter jw(false);
      jw.BeginObject();
      jw.Field("jsonrpc", "2.0");
      WriteJsonRpcId(jw, id);
      jw.Key("result");
      jw.BeginObject();
      jw.EndObject();
      jw.EndObject();
      out << jw.TakeString() << "\n" << std::flush;
      continue;
    }

    if (method == "tools/list") {
      HandleToolsList(out, id);
      continue;
    }

    if (method == "tools/call") {
      HandleToolsCall(session, startup_args, *req, id, out);
      continue;
    }

    if (id != nullptr) {
      SendError(out, id, -32601,
                "Method not found: " + std::string(method));
    }
  }
  return 0;
}

}  // namespace reclidra::cli
