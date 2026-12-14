#ifndef RECLIDRA_ANALYSIS_CALL_GRAPH_H_
#define RECLIDRA_ANALYSIS_CALL_GRAPH_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "reclidra/analysis/disassembler.h"
#include "reclidra/analysis/xref_indexer.h"

namespace reclidra::analysis {

struct CallGraphOptions {
  size_t max_depth = 2;
  uint32_t min_size = 0;
  size_t max_children_per_node = 32;
  size_t max_nodes = 256;
};

struct CallGraphNode {
  uint32_t rva = 0;
  uint32_t size = 0;
  bool from_pdata = false;
  uint32_t incoming_xrefs = 0;
  uint32_t total_callees = 0;
  uint32_t filtered_callees = 0;
  bool is_cycle = false;
  bool already_expanded = false;
  bool truncated_by_depth = false;
  bool truncated_by_limit = false;
  std::vector<std::string> vtables;
  std::vector<std::string> strings;
  std::vector<CallGraphNode> children;
};

// Builds a recursive call graph rooted at `rva` with cycle protection, `.pdata`
// sizes, incoming XREF counts, and up to 3 key strings/RTTI VTables per node.
[[nodiscard]] CallGraphNode BuildCallGraph(
    const AnnotationContext& ctx, const std::vector<XrefRecord>& xrefs,
    uint32_t rva, const CallGraphOptions& options = {});

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_CALL_GRAPH_H_
