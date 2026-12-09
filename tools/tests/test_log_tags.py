#!/usr/bin/env python3
#
# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.
#
"""Tests of the log tags (docs/LOG_TAGS.md): generator, C/Python id agreement, decoder.

    python3 -m unittest discover -s tools/tests -v          (from the repository root)

Needs a host C compiler with __FILE_NAME__ (GCC >= 12, clang >= 9; CC overrides "cc").
SPSEC_LOG_TAGS_ROOTS (os.pathsep-separated source roots, e.g. common, spsec_participant,
spsec_can_protocol, platform and src of a participant checkout) adds those call sites to the
uniqueness and round-trip tests; default: this repository only.
SPSEC_LOG_TAGS_RECORD_ELF: executables built with SPSEC_LOG_TAGS=1 SPSEC_LOG_TAGS_RECORD=1
(os.pathsep-separated); every call site compiled into them must be in the table with the same
text.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))

import log_decode  # noqa: E402
import log_tags  # noqa: E402

CC = os.environ.get("CC", "cc")


def roots():
    extra = [r for r in os.environ.get("SPSEC_LOG_TAGS_ROOTS", "").split(os.pathsep) if r]
    return extra or [REPO]


def c_literal(b):
    """bytes -> C string literal (hex escapes closed by literal concatenation)."""
    out = ['"']
    for ch in b:
        c = chr(ch)
        if c in '"\\':
            out.append("\\" + c)
        elif 32 <= ch < 127:
            out.append(c)
        else:
            out.append('\\x%02x" "' % ch)
    out.append('"')
    return "".join(out)


STUBS = r'''
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "spsec_common.h"
void platform_log_write(const char *data_ptr, size_t len) { fwrite(data_ptr, 1, len, stdout); }
void platform_log_flush(void) { fflush(stdout); }
void platform_log_configure_file(const char *p, size_t s, int r) { (void)p; (void)s; (void)r; }
void platform_log_cleanup(void) {}
void platform_time_format(char *buf_ptr, size_t buf_size, const char *level_ptr,
                          const char *logger_ptr) {
  snprintf(buf_ptr, buf_size, "%s - %s - %s - ", "12.345678", level_ptr ? level_ptr : "",
           logger_ptr ? logger_ptr : "");
}
void run_all(void);
int main(void) {
  current_log_level = LOG_LEVEL_DEBUG;
  run_all();
  return 0;
}
'''

CONV_RE = re.compile(rb"%(0?)(\d*)(z?)(l{0,2})(.?)")


def sample_args(fmt, variant):
    """C argument expressions for every conversion print_formatted_message consumes."""
    args = []
    i = 0
    while True:
        j = fmt.find(b"%", i)
        if j < 0:
            break
        if fmt[j + 1:j + 2] == b"%":
            i = j + 2
            continue
        m = CONV_RE.match(fmt, j)
        z, ell, spec = m.group(3), m.group(4), m.group(5)
        i = m.end()
        neg = variant == 1
        if spec == b"d":
            ty = {b"": "int", b"l": "long", b"ll": "long long"}[ell]
            args.append(f"({ty})({'-' if neg else ''}{123456 if not ell else 1234567890123 if ell == b'll' else 1234567})")
        elif spec == b"u":
            if z:
                args.append(f"(size_t){7 if neg else 4096}u")
            else:
                ty = {b"": "unsigned int", b"l": "unsigned long", b"ll": "unsigned long long"}[ell]
                args.append(f"({ty}){'4294967295u' if neg and not ell else '18446744073709551615ull' if ell == b'll' and neg else '42u'}")
        elif spec in (b"x", b"X"):
            ty = {b"": "unsigned int", b"l": "unsigned long", b"ll": "unsigned long long"}[ell]
            args.append(f"({ty}){'0xdeadbeefu' if not neg else '0x5u'}")
        elif spec == b"s":
            args.append('"a \\"quoted\\" str\\\\ with \\t tab"' if neg else '"text"')
        elif spec == b"c":
            args.append("'Q'" if neg else "'%'")
        elif spec == b"p":
            args.append("(void *)0" if neg else "(void *)(uintptr_t)0x1234")
        else:
            continue  # not consumed by print_formatted_message (e.g. %.*s, %i)
    return args


class LogTagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sites, cls.errors = log_tags.scan(roots())
        cls.messages, cls.collisions = log_tags.build_table(cls.sites)
        cls.tmp = tempfile.mkdtemp(prefix="log_tags_test_")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def compile(self, name, sources, defines):
        exe = os.path.join(self.tmp, name)
        cmd = [CC, "-std=gnu11", "-O1", "-Wall", "-Wno-format", "-I" + os.path.join(REPO, "include"),
               "-I" + os.path.join(REPO, "hal", "include"), "-o", exe] + \
              ["-D" + d for d in defines] + sources
        subprocess.run(cmd, check=True)
        return exe

    def test_every_call_site_has_a_unique_id(self):
        self.assertEqual(self.errors, [], "call sites the generator cannot resolve")
        self.assertEqual(self.collisions, [], "id collisions")
        self.assertGreater(len(self.sites), 0)
        by_key = {}
        for s in self.sites:
            key = (s["basename"], s["format"], s["logger"])
            by_key.setdefault(key, set()).add(s["id"])
        ids = {}
        for key, idset in by_key.items():
            self.assertEqual(len(idset), 1, key)
            ids.setdefault(next(iter(idset)), []).append(key)
        self.assertEqual([v for v in ids.values() if len(v) > 1], [])

    def test_ids_are_stable_against_moved_lines(self):
        a = log_tags.log_id("x.c", b"Value %u")
        self.assertEqual(a, log_tags.log_id("x.c", b"Value %u"))
        self.assertNotEqual(a, log_tags.log_id("y.c", b"Value %u"))
        self.assertNotEqual(a, log_tags.log_id("x.c", b"Value %d"))
        long_a, long_b = b"x" * 200, b"x" * 201
        self.assertNotEqual(log_tags.log_id("x.c", long_a), log_tags.log_id("x.c", long_b))

    def test_decoder_round_trips_every_format(self):
        """All formats of the scanned sources (plus edge cases), each with two argument sets,
        through the C formatter (tags off) and emitter + decoder (tags on): same lines."""
        formats = sorted({s["format"] for s in self.sites if s["kind"] == "log"})
        formats += [b"plain", b"%%d %d%%", b"%05d|%-5d|%5s|%c|%i|%.*s|%08lx|%5lu|%3zu|%llu|%lld|%x",
                    b"%02X%02x %s", b"trailing %", b"%zx %zd", b"%ld %5ld %05ld", b"%p", b"%lld %020lld"]
        calls = []
        for f in formats:
            for variant in (0, 1):
                args = sample_args(f, variant)
                if len(args) > 9:
                    continue
                calls.append("  LOG_CRITICAL(logger_name_ptr, " + ", ".join([c_literal(f)] + args) + ");")
        calls += ["  LOG_WARNING(logger_name_ptr, \"array:\");",
                  # one entry: the chunks below must not split the block
                  "  { uint8_t b[3] = {1, 0xab, 0xff}; LOG_INFO_ARRAY(logger_name_ptr, \"bytes\", b, 3);\n"
                  "    LOG_INFO_HEX(logger_name_ptr, \"hex\", b, 3); }",
                  "  LOG_DEBUG(logger_name_ptr, \"%s\", (const char *)0);"]
        # Small translation units keep the compiler's memory low (each site folds a hash).
        head = ["#include <stdint.h>", "#include <stddef.h>", '#include "spsec_common.h"',
                'static const char *logger_name_ptr = "harness";']
        chunk = 40
        harnesses, names = [], []
        for k in range(0, len(calls), chunk):
            name = "run_%d" % (k // chunk)
            path = os.path.join(self.tmp, "harness_msgs_%d.c" % (k // chunk))
            with open(path, "w") as fh:
                fh.write("\n".join(head + ["void %s(void);" % name, "void %s(void) {" % name]
                                   + calls[k:k + chunk] + ["}"]) + "\n")
            harnesses.append(path)
            names.append(name)
        harness = os.path.join(self.tmp, "harness_main.c")
        with open(harness, "w") as fh:
            fh.write("".join("void %s(void);\n" % n for n in names)
                     + "void run_all(void);\nvoid run_all(void) {\n"
                     + "".join("  %s();\n" % n for n in names) + "}\n")
        stubs = os.path.join(self.tmp, "harness_stubs.c")
        with open(stubs, "w") as fh:
            fh.write(STUBS)
        src = [os.path.join(REPO, "spsec_common.c"), stubs, harness] + harnesses
        full = self.compile("full", src, [])
        tags = self.compile("tags", src, ["SPSEC_LOG_TAGS=1"])
        out_full = subprocess.run([full], check=True, capture_output=True).stdout.decode("utf-8", "replace")
        out_tags = subprocess.run([tags], check=True, capture_output=True).stdout.decode("utf-8", "replace")
        sites, errors = log_tags.scan(harnesses)
        self.assertEqual(errors, [])
        messages, collisions = log_tags.build_table(sites)
        self.assertEqual(collisions, [])
        target = "lp64" if subprocess.run([CC, "-dM", "-E", "-x", "c", os.devnull], capture_output=True,
                                          text=True).stdout.find("__LP64__") >= 0 else "ilp32"
        dec = log_decode.Decoder({"messages": messages}, target=target)
        a = out_full.splitlines()
        b = [dec.decode_line(x) for x in out_tags.splitlines()]
        self.assertTrue(all(x.startswith("12.345678 #") for x in out_tags.splitlines()), out_tags[:400])
        self.assertEqual(len(a), len(b))
        for x, y in zip(a, b):
            self.assertEqual(x, y)
        self.assertGreater(len(a), 2 * len(formats) - 10)

    def test_c_hash_equals_python_hash(self):
        """SPSEC_LOG_HASH + spsec_log_id of include/spsec_common.h against log_tags.log_id."""
        texts = sorted({(s["basename"], s["format"]) for s in self.sites})[:2000]
        texts += [("a.c", b""), ("a_very_long_file_name_beyond_32_chars_x.c", b"y" * 300)]
        body = ["#include <stdio.h>", "#include <stdint.h>", '#include "spsec_common.h"']
        nfun = 0
        for k, (f, t) in enumerate(texts):
            if k % 50 == 0:
                body.append(("}\n" if k else "") + "static void part_%d(void) {" % (k // 50))
                nfun += 1
            body.append("  { static const char f_[] = %s SPSEC_LOG_PAD32; "
                        "static const char t_[] = %s SPSEC_LOG_PAD128; "
                        "uint32_t h = SPSEC_LOG_HASH(f_, t_, sizeof(%s) - 1); "
                        'printf("%%06x\\n", (unsigned)spsec_log_id(h)); }'
                        % (c_literal(f.encode()), c_literal(t), c_literal(t)))
        body += ["}", "int main(void) {"] + ["  part_%d();" % i for i in range(nfun)] + ["  return 0;", "}"]
        src = os.path.join(self.tmp, "hash_check.c")
        with open(src, "w") as fh:
            fh.write("\n".join(body) + "\n")
        exe = self.compile("hash_check", [src], ["SPSEC_LOG_TAGS=1"])
        got = subprocess.run([exe], check=True, capture_output=True, text=True).stdout.split()
        want = ["%06x" % log_tags.log_id(f, t) for f, t in texts]
        self.assertEqual(got, want)

    def test_decoder_passes_other_lines(self):
        dec = log_decode.Decoder({"messages": {}})
        self.assertEqual(dec.decode_line("12.0 - INFO - x - text"), "12.0 - INFO - x - text")
        self.assertIn("unknown id", dec.decode_line("12.0 #E00abcd 1"))
        self.assertEqual(log_decode.parse_arg('"a\\x20b\\x22"'), ("s", 'a b"'))
        self.assertEqual(log_decode.parse_arg("-1f"), ("i", -31))

    def test_record_section_matches_table(self):
        elfs = [e for e in os.environ.get("SPSEC_LOG_TAGS_RECORD_ELF", "").split(os.pathsep) if e]
        if not elfs:
            self.skipTest("SPSEC_LOG_TAGS_RECORD_ELF not set")
        table = {(s["basename"], s["format"]) for s in self.sites}
        seen = 0
        for elf in elfs:
            out = os.path.join(self.tmp, "records.bin")
            subprocess.run(["objcopy", "-O", "binary", "--only-section=spsec_log_records", elf, out],
                           check=True)
            with open(out, "rb") as fh:
                recs = [r for r in fh.read().split(b"\0") if r]
            for r in recs:
                f, line, level, text = r.split(b"\x1f", 3)
                seen += 1
                self.assertIn((f.decode(), text), table, f"{f.decode()}:{line.decode()} {text!r}")
        self.assertGreater(seen, 0)


if __name__ == "__main__":
    unittest.main()
