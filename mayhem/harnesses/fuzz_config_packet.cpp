// Fuzzes a fuzzed bmv2 JSON config AND a fuzzed packet in one input: the config is loaded with
// P4Objects::init_objects, then the packet runs through its parser, pipelines and deparser, so the
// attacker-defined parser ops / actions / primitives (push, pop, ...) actually execute.
// Input layout: <JSON bytes> 0x00 <packet bytes>.
//
// The config loader on its own is fuzz_p4objects' job. To spend this target's time on the packet
// path, a structure-aware custom mutator (below) keeps the 0x00 split and mutates the packet part in
// 15 of 16 mutations, leaving the (valid, seeded) config intact; the config part is mutated in the rest.
#include <json/json.h>

#include <cstring>
#include <sstream>

#include "bm_common.h"

// Weak: provided by libFuzzer; absent (and never called) in the -standalone reproducer.
extern "C" __attribute__((weak)) size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max_size);

namespace {

// log_msg's two std::exit(1) paths (src/bm_sim/core/primitives.cpp, log_msg::operator()): a '{'
// with no matching '}' ("No matching \"}\" in call to log_msg()") and a placeholder count that
// differs from the argument count ("Not enough arguments for format string"). bmv2 checks the P4
// program's format string only at packet time, and its error path is a deliberate process exit.
// This replays that scan on the format string (without the substitutions, which insert no braces),
// in original-string positions,
// so a log_msg call with a well-formed format string is still run on the packet.
bool log_msg_exits(const std::string &format, size_t nargs) {
  const std::string &str = format;
  std::string::size_type open = 0, end = 0, tmp;
  size_t counter = 0;
  while ((open = str.find('{', open + 1)) != std::string::npos) {
    if (str[open - 1] == '\\') continue;
    tmp = open;
    while ((end = str.find('}', tmp)) != std::string::npos) {
      if (str[end - 1] == '\\')
        tmp = end + 1;
      else
        break;
    }
    if (end == std::string::npos) return true;
    // Upstream resumes the search one character further when it substituted an argument (open +=
    // repr size, then find from open + 1), so mirror that.
    open = counter < nargs ? end + 1 : end;
    counter++;
  }
  return counter != nargs;
}

// Primitive calls whose documented job is to terminate the switch, so a P4 program that reaches them
// asks for its own termination; that is not a bmv2 defect:
//  - assert / assume abort when their argument is false (src/bm_sim/core/primitives.cpp, assert_ /
//    assume_ -> _BM_COND_ABORT);
//  - log_msg, only when its format string and argument list disagree (log_msg_exits above). The
//    call's parameters are (string format, parameters_vector args) as P4Objects encodes them; a call
//    of any other shape is not filtered.
// Only an action primitive's "op" value is matched (any JSON object whose "op" is one of these),
// so a header, field or action merely *named* "assert" is still fuzzed.
bool calls_terminating_primitive(const Json::Value &v) {
  if (v.isObject()) {
    const Json::Value &op = v["op"];
    if (op.isString()) {
      const std::string s = op.asString();
      if (s == "assert" || s == "assume") return true;
      const Json::Value &ps = v["parameters"];
      if (s == "log_msg" && ps.isArray() && ps.size() == 2 && ps[0].isObject() &&
          ps[1].isObject() && ps[0]["type"] == "string" && ps[0]["value"].isString() &&
          ps[1]["type"] == "parameters_vector" && ps[1]["value"].isArray() &&
          log_msg_exits(ps[0]["value"].asString(), ps[1]["value"].size()))
        return true;
    }
    for (const auto &name : v.getMemberNames())
      if (calls_terminating_primitive(v[name])) return true;
  } else if (v.isArray()) {
    for (const auto &e : v)
      if (calls_terminating_primitive(e)) return true;
  }
  return false;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const void *nul = memchr(data, 0, size);
  if (nul == nullptr) return -1;
  size_t json_len = static_cast<const uint8_t *>(nul) - data;
  std::string json(reinterpret_cast<const char *>(data), json_len);
  {
    Json::Value root;
    Json::CharReaderBuilder rb;
    std::istringstream is(json);
    std::string errs;
    // Not parseable: init_objects rejects it anyway (and fuzz_p4objects covers that path).
    if (!Json::parseFromStream(rb, is, &root, &errs)) return -1;
    if (calls_terminating_primitive(root)) return -1;
  }
  auto loaded = bmfuzz::load(json);
  if (!loaded) return 0;
  bmfuzz::run_packet(*loaded, data + json_len + 1, size - json_len - 1);
  return 0;
}

// Structure-aware mutation: <config> 0x00 <packet>. Mostly mutates the packet; sometimes the config.
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size,
                                          unsigned int seed) {
  uint8_t *nul = static_cast<uint8_t *>(memchr(data, 0, size));
  if (nul == nullptr) return LLVMFuzzerMutate(data, size, max_size);
  size_t json_len = nul - data;
  size_t pkt_off = json_len + 1;
  if ((seed & 15) != 0) {
    // Packet only: the config bytes stay as they are.
    if (max_size <= pkt_off) return size;
    return pkt_off + LLVMFuzzerMutate(data + pkt_off, size - pkt_off, max_size - pkt_off);
  }
  // Config only: mutate it in a scratch copy, then re-attach the packet unchanged.
  std::string pkt(reinterpret_cast<const char *>(data + pkt_off), size - pkt_off);
  if (max_size <= pkt.size() + 1) return size;
  size_t room = max_size - pkt.size() - 1;
  size_t new_json = LLVMFuzzerMutate(data, json_len, room);
  data[new_json] = 0;
  memcpy(data + new_json + 1, pkt.data(), pkt.size());
  return new_json + 1 + pkt.size();
}
