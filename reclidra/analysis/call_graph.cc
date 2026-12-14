#include "reclidra/analysis/call_graph.h"

#include <algorithm>
#include <unordered_set>

namespace reclidra::analysis {
namespace {

[[nodiscard]] uint32_t QuickFunctionSize(const AnnotationContext& ctx,
                                         uint32_t rva) noexcept {
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(rva);
        root != nullptr && root->end_rva > root->begin_rva) {
      return root->end_rva - root->begin_rva;
    }
  }
  return 0;
}

[[nodiscard]] uint32_t CanonicalFuncRva(const AnnotationContext& ctx,
                                        uint32_t rva) noexcept {
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(rva);
        root != nullptr) {
      return root->begin_rva;
    }
  }
  return rva;
}

[[nodiscard]] CallGraphNode BuildNodeRecursive(
    const AnnotationContext& ctx, const std::vector<XrefRecord>& xrefs,
    uint32_t rva, size_t depth, const CallGraphOptions& options,
    std::unordered_set<uint32_t>* active_path,
    std::unordered_set<uint32_t>* expanded_nodes, size_t* total_nodes) {
  const uint32_t canonical_rva = CanonicalFuncRva(ctx, rva);
  CallGraphNode node;
  node.rva = canonical_rva;

  if (active_path->count(canonical_rva) > 0) {
    node.is_cycle = true;
    node.size = QuickFunctionSize(ctx, canonical_rva);
    node.from_pdata = (node.size > 0);
    node.incoming_xrefs =
        static_cast<uint32_t>(FindXrefsTo(xrefs, canonical_rva).size());
    return node;
  }

  const auto fn = AnalyzeFunction(ctx, xrefs, canonical_rva);
  node.rva = fn.begin_rva;
  node.size = fn.end_rva > fn.begin_rva ? (fn.end_rva - fn.begin_rva) : 0U;
  node.from_pdata = fn.from_pdata;
  node.incoming_xrefs = static_cast<uint32_t>(fn.incoming.size());
  node.total_callees = static_cast<uint32_t>(fn.callees.size());

  const size_t max_vt = std::min<size_t>(fn.vtables.size(), 3);
  node.vtables.reserve(max_vt);
  for (size_t i = 0; i < max_vt; ++i) {
    node.vtables.push_back(fn.vtables[i].second);
  }
  const size_t max_str = std::min<size_t>(fn.strings.size(), 3);
  node.strings.reserve(max_str);
  for (size_t i = 0; i < max_str; ++i) {
    node.strings.push_back(fn.strings[i].second);
  }

  if (expanded_nodes->count(node.rva) > 0) {
    node.already_expanded = true;
    return node;
  }
  expanded_nodes->insert(node.rva);

  if (fn.callees.empty()) {
    return node;
  }
  if (depth >= options.max_depth) {
    node.truncated_by_depth = true;
    return node;
  }

  active_path->insert(node.rva);

  size_t emitted = 0;
  for (uint32_t callee : fn.callees) {
    const uint32_t callee_root = CanonicalFuncRva(ctx, callee);
    if (options.min_size > 0) {
      const uint32_t sz = QuickFunctionSize(ctx, callee_root);
      if (sz > 0 && sz < options.min_size) {
        ++node.filtered_callees;
        continue;
      }
      if (sz == 0) {
        const uint32_t est_end =
            ctx.image != nullptr ? EstimateLeafFunctionEnd(*ctx.image, callee_root)
                                 : callee_root;
        const uint32_t est_sz =
            est_end > callee_root ? (est_end - callee_root) : 0U;
        if (est_sz < options.min_size) {
          ++node.filtered_callees;
          continue;
        }
      }
    }

    if (emitted >= options.max_children_per_node ||
        *total_nodes >= options.max_nodes) {
      node.truncated_by_limit = true;
      break;
    }

    ++(*total_nodes);
    ++emitted;
    node.children.push_back(BuildNodeRecursive(
        ctx, xrefs, callee_root, depth + 1, options, active_path,
        expanded_nodes, total_nodes));
  }

  active_path->erase(node.rva);
  return node;
}

}  // namespace

CallGraphNode BuildCallGraph(const AnnotationContext& ctx,
                             const std::vector<XrefRecord>& xrefs, uint32_t rva,
                             const CallGraphOptions& options) {
  std::unordered_set<uint32_t> active_path;
  std::unordered_set<uint32_t> expanded_nodes;
  size_t total_nodes = 1;
  return BuildNodeRecursive(ctx, xrefs, rva, /*depth=*/0, options, &active_path,
                            &expanded_nodes, &total_nodes);
}

}  // namespace reclidra::analysis
