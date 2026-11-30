// Shared helpers for the bmv2 fuzz harnesses: load a bmv2 JSON config through the public
// bm::P4Objects API and push one packet through its parser -> pipelines -> deparser.
#pragma once
#include <bm/bm_sim/P4Objects.h>
#include <bm/bm_sim/deparser.h>
#include <bm/bm_sim/lookup_structures.h>
#include <bm/bm_sim/packet.h>
#include <bm/bm_sim/parser.h>
#include <bm/bm_sim/phv_source.h>
#include <bm/bm_sim/pipeline.h>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <ostream>
#include <sstream>
#include <streambuf>
#include <string>

namespace bmfuzz {

// Discards P4Objects' error text (it is written for a human operator).
class NullBuf : public std::streambuf {
 protected:
  int overflow(int c) override { return c; }
};

inline std::ostream &null_stream() {
  static NullBuf buf;
  static std::ostream os(&buf);
  return os;
}

// One loaded config + its PHV source. Built per input (or once, for fixed configs).
struct Loaded {
  std::unique_ptr<bm::P4Objects> objs;
  std::unique_ptr<bm::LookupStructureFactory> factory;
  std::unique_ptr<bm::PHVSourceIface> phv_source;
};

// Returns nullptr when init_objects rejects the config. P4Objects reports config errors two ways:
// a non-zero return (its own json_exception validators) and C++ exceptions escaping from jsoncpp
// (malformed JSON, Json::LogicError on a wrongly-typed member) or from std::map/vector::at() on an
// unknown name. Both mean "config rejected" and are the loader's error-reporting contract; the
// targets here hunt memory-safety bugs, UB and aborts (asserts), which are not caught.
inline std::unique_ptr<Loaded> load(const std::string &json) {
  auto l = std::make_unique<Loaded>();
  l->objs = std::make_unique<bm::P4Objects>(null_stream());
  l->factory = std::make_unique<bm::LookupStructureFactory>();
  std::istringstream is(json);
  try {
    if (l->objs->init_objects(&is, l->factory.get()) != 0) return nullptr;
  } catch (const std::exception &) {
    return nullptr;
  }
  l->phv_source = bm::PHVSourceIface::make_phv_source();
  l->phv_source->set_phv_factory(0, &l->objs->get_phv_factory());
  return l;
}

// Runs the packet the way a v1model/simple_switch-style target does: parser "parser",
// control pipelines "ingress" then "egress", deparser "deparser" (names bmv2's p4c backend emits).
inline void run_packet(Loaded &l, const uint8_t *data, size_t size) {
  bm::Packet pkt = bm::Packet::make_new(
      static_cast<int>(size),
      bm::PacketBuffer(size + 512, reinterpret_cast<const char *>(data), size),
      l.phv_source.get());
  if (auto *parser = l.objs->get_parser_rt("parser")) parser->parse(&pkt);
  for (const char *name : {"ingress", "egress"}) {
    if (auto *pipe = l.objs->get_pipeline_rt(name)) pipe->apply(&pkt);
  }
  if (auto *dep = l.objs->get_deparser_rt("deparser")) dep->deparse(&pkt);
}

}  // namespace bmfuzz
