// Fuzzes the bmv2 JSON config loader: bm::P4Objects::init_objects (header types, parsers incl.
// shift/advance ops, expressions, actions, pipelines, tables, checksums, externs).
#include "bm_common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string json(reinterpret_cast<const char *>(data), size);
  auto loaded = bmfuzz::load(json);
  (void)loaded;
  return 0;
}
