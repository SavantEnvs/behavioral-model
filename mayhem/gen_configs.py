#!/usr/bin/env python3
"""Embed bmv2 JSON configs into a C++ header: gen_configs.py <out.h> <json>..."""
import sys
out, files = sys.argv[1], sys.argv[2:]
with open(out, "w") as f:
    f.write("#pragma once\n#include <cstddef>\nstatic const char *const kConfigs[] = {\n")
    for p in files:
        data = open(p, "rb").read()
        f.write("  // %s\n  \"%s\",\n" % (p, "".join("\\x%02x" % b for b in data)))
    f.write("};\nstatic const size_t kNumConfigs = %d;\n" % len(files))
