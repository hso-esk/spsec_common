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
"""Log tag table generator (docs/LOG_TAGS.md).

Scans C sources for the SPsec log macros (LOG_DEBUG ... LOG_CRITICAL, LOG_*_ARRAY, LOG_*_HEX,
LOG_SECRET), computes for every call site the message id the firmware prints with
SPSEC_LOG_TAGS (24 bits of a hash of file name and format text, SPSEC_LOG_HASH and
spsec_log_id() in include/spsec_common.h) and writes the decode table that tools/log_decode.py reads.

    python3 tools/log_tags.py ROOT [ROOT ...] [-o table.json] [--tsv table.tsv] [--stats]

Exit status 1 on an id collision (two different messages with the same id), a format that is
not a string literal or a logger name that cannot be resolved; the table is not written then.
"""
import argparse
import json
import os
import re
import sys

# Must match SPSEC_LOG_ID_FILE_LEN / SPSEC_LOG_ID_TEXT_LEN and SPSEC_LOG_HASH / spsec_log_id()
# in include/spsec_common.h.
HASH_FILE_LEN = 32
HASH_TEXT_LEN = 128
M32 = 0xFFFFFFFF

LEVELS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40, "CRITICAL": 50}
LEVEL_NAMES = {v: k for k, v in LEVELS.items()}
LEVEL_LETTERS = {10: "D", 20: "I", 30: "W", 40: "E", 50: "C"}

SKIP_DIRS = {"build", "external", "tests", "test", ".git", "fuzz", "canopens_configurator_python",
             "wireshark", "documentation", "formal_verification", "test_vectors"}

CALL_RE = re.compile(r"\b(LOG_(?:DEBUG|INFO|WARNING|ERROR|CRITICAL)(?:_ARRAY|_HEX)?|LOG_SECRET|"
                     r"LOG_ARRAY|LOG_HEX)\s*\(")
NAME_DEF_RE = re.compile(r"\b(?:static\s+)?(?:const\s+)?char\s*(?:const\s*)?\*\s*(?:const\s+)?"
                         r"([A-Za-z_]\w*)\s*=\s*(\"(?:[^\"\\]|\\.)*\")\s*;"
                         r"|\b(?:static\s+)?const\s+char\s+([A-Za-z_]\w*)\s*\[\s*\]\s*=\s*"
                         r"(\"(?:[^\"\\]|\\.)*\")\s*;")


class ScanError(Exception):
    pass


def k_of(i):
    """SPSEC_LOG_KI(i): odd pseudo-random weight of byte position i."""
    x = ((i + 1) * 0x9E3779B1) & M32
    return (((x ^ (x >> 15)) * 0x85EBCA77) & M32) | 1


def log_hash(file_name, text):
    """SPSEC_LOG_HASH(file, text, len): the constant the compiler passes to spsec_log_tag()."""
    fb = file_name.encode()
    tb = text if isinstance(text, bytes) else text.encode()
    s = 0
    for i in range(min(len(tb), HASH_TEXT_LEN)):
        s += tb[i] * k_of(i)
    for j in range(min(len(fb), HASH_FILE_LEN)):
        s += fb[j] * k_of(HASH_TEXT_LEN + j)
    s += (len(tb) & 0xFFFF) * k_of(HASH_TEXT_LEN + HASH_FILE_LEN)
    return s & M32


def mix_id(h):
    """spsec_log_id(): murmur3 finaliser, folded to 24 bits."""
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & M32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & M32
    h ^= h >> 16
    return (h ^ (h >> 24)) & 0xFFFFFF


def log_id(file_name, text):
    """24-bit id of a message as the firmware prints it."""
    return mix_id(log_hash(file_name, text))


def strip_comments(src):
    """Comments become spaces (newlines kept); also returns a mask with literal contents blanked."""
    out, mask = [], []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            mask.append(" " * (j - i))
            i = j
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank = "".join(ch if ch == "\n" else " " for ch in src[i:j])
            out.append(blank)
            mask.append(blank)
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(src[i:j])
            mask.append(c + "x" * (j - i - 2) + c if j - i >= 2 else src[i:j])
            i = j
        else:
            out.append(c)
            mask.append(c)
            i += 1
    return "".join(out), "".join(mask)


def blank_directives(code, mask):
    """Preprocessor lines (with continuations) are not scanned for calls (macro definitions)."""
    lines_c, lines_m = code.split("\n"), mask.split("\n")
    cont = False
    for k, lm in enumerate(lines_m):
        if cont or lm.lstrip().startswith("#"):
            cont = lm.rstrip().endswith("\\")
            lines_m[k] = " " * len(lm)
        else:
            cont = False
    return code, "\n".join(lines_m)


def split_args(code, mask, start):
    """start: index after '('. Returns (list of argument strings, index after ')')."""
    depth, args, cur = 0, [], start
    i = start
    while i < len(mask):
        ch = mask[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                args.append(code[cur:i])
                return args, i + 1
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(code[cur:i])
            cur = i + 1
        i += 1
    raise ScanError("unterminated macro call")


ESCAPES = {"n": 10, "t": 9, "r": 13, "0": 0, "a": 7, "b": 8, "f": 12, "v": 11, "\\": 92, "'": 39,
           '"': 34, "?": 63, "e": 27}


def c_literal_bytes(lit):
    """Value of one C string literal (with quotes) as bytes."""
    body = lit[1:-1]
    out = bytearray()
    i = 0
    while i < len(body):
        c = body[i]
        if c != "\\":
            out += c.encode()
            i += 1
            continue
        e = body[i + 1]
        if e == "x":
            m = re.match(r"[0-9a-fA-F]+", body[i + 2:])
            out.append(int(m.group(0), 16) & 0xFF)
            i += 2 + len(m.group(0))
        elif e in "01234567":
            m = re.match(r"[0-7]{1,3}", body[i + 1:])
            out.append(int(m.group(0), 8) & 0xFF)
            i += 1 + len(m.group(0))
        elif e == "\n":
            i += 2
        else:
            out.append(ESCAPES[e])
            i += 2
    return bytes(out)


TOKEN_RE = re.compile(r"\s*(\"(?:[^\"\\]|\\.)*\"|SPSEC_MSG\s*\(|[(),])", re.S)


def eval_format(expr):
    """A format argument: adjacent string literals, optionally SPSEC_MSG(full, short).
    Returns (full bytes, short bytes or None)."""
    expr = expr.strip()
    m = re.fullmatch(r"SPSEC_MSG\s*\((.*)\)", expr, re.S)
    if m:
        inner = m.group(1)
        _, mask = strip_comments(inner)
        parts, _ = split_args(inner + ")", mask + ")", 0)
        if len(parts) != 2:
            raise ScanError("SPSEC_MSG needs two arguments")
        full, _ = eval_format(parts[0])
        short, _ = eval_format(parts[1])
        return full, short
    lits = re.findall(r"\"(?:[^\"\\]|\\.)*\"", expr)
    rest = re.sub(r"\"(?:[^\"\\]|\\.)*\"", "", expr).strip()
    if not lits or rest:
        raise ScanError("format is not a string literal: " + " ".join(expr.split()))
    return b"".join(c_literal_bytes(x) for x in lits), None


def resolve_name(expr, names):
    expr = " ".join(expr.split())
    if re.fullmatch(r"\"(?:[^\"\\]|\\.)*\"", expr):
        return c_literal_bytes(expr).decode()
    if expr in names:
        return names[expr]
    return None


def scan_file(path, rel):
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        src = fh.read()
    code, mask = strip_comments(src)
    names = {}
    for m in NAME_DEF_RE.finditer(code):
        ident, lit = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        if ident in names and names[ident] != c_literal_bytes(lit).decode():
            names[ident] = None  # defined twice with different texts: not resolvable
        else:
            names[ident] = c_literal_bytes(lit).decode()
    code, mask = blank_directives(code, mask)
    sites, errors = [], []
    base = os.path.basename(path)
    for m in CALL_RE.finditer(mask):
        macro = m.group(1)
        line = src.count("\n", 0, m.start()) + 1
        where = f"{rel}:{line}"
        try:
            args, _ = split_args(code, mask, m.end())
            if macro in ("LOG_ARRAY", "LOG_HEX"):
                level_expr, args = args[0].strip(), args[1:]
                level = LEVELS[level_expr.replace("LOG_LEVEL_", "")]
                kind = "array" if macro == "LOG_ARRAY" else "hex"
            elif macro == "LOG_SECRET":
                level, kind = LEVELS["DEBUG"], "secret"
            else:
                parts = macro.split("_")
                level = LEVELS[parts[1]]
                kind = {"ARRAY": "array", "HEX": "hex"}.get(parts[2] if len(parts) > 2 else "", "log")
            name_expr = args[0]
            if kind == "log":
                if len(args) < 2:
                    raise ScanError("no format argument")
                full, short = eval_format(args[1])
                nargs = len(args) - 2
            else:
                if len(args) != 4:
                    raise ScanError(f"{macro} needs name, message, array, len")
                msg, msg_short = eval_format(args[1])
                if b"%" in msg:
                    raise ScanError(f"{macro} message must not contain '%'")
                full = msg + b" %s"
                short = msg_short + b" %s" if msg_short is not None else None
                nargs = 1
            logger = resolve_name(name_expr, names)
            if logger is None:
                raise ScanError("logger name not resolvable to a string literal: "
                                + " ".join(name_expr.split()))
            sites.append({
                "id": log_id(base, full), "level": level, "kind": kind, "file": rel,
                "basename": base, "line": line, "logger": logger,
                "format": full, "short": short, "nargs": nargs,
            })
        except (ScanError, KeyError, IndexError) as exc:
            errors.append(f"{where}: {macro}: {exc}")
    return sites, errors


def iter_sources(roots, skip_dirs=SKIP_DIRS):
    for root in roots:
        root = os.path.abspath(root)
        label = os.path.basename(root.rstrip("/"))
        if os.path.isfile(root):
            yield root, os.path.relpath(root)
            continue
        for d, dirs, files in os.walk(root):
            dirs[:] = sorted(x for x in dirs if x not in skip_dirs and not x.startswith("build"))
            for f in sorted(files):
                if f.endswith((".c", ".h")):
                    p = os.path.join(d, f)
                    yield p, os.path.join(label, os.path.relpath(p, root))


def scan(roots, skip_dirs=SKIP_DIRS):
    sites, errors = [], []
    for path, rel in iter_sources(roots, skip_dirs):
        s, e = scan_file(path, rel)
        sites += s
        errors += e
    return sites, errors


def build_table(sites):
    """Groups call sites by id. Returns (messages dict, collision list)."""
    messages, collisions = {}, []
    for s in sites:
        key = f"{s['id']:06x}"
        ent = messages.get(key)
        if ent is None:
            messages[key] = {
                "file": s["basename"], "logger": s["logger"],
                "format": s["format"].decode("utf-8", "surrogateescape"),
                "short": None if s["short"] is None else s["short"].decode("utf-8", "surrogateescape"),
                "kind": s["kind"], "levels": [LEVEL_NAMES[s["level"]]],
                "sites": [[s["file"], s["line"]]],
            }
            continue
        same = (ent["file"] == s["basename"]
                and ent["format"] == s["format"].decode("utf-8", "surrogateescape")
                and ent["logger"] == s["logger"])
        if not same:
            collisions.append(f"id {key}: {ent['sites'][0][0]}:{ent['sites'][0][1]} and "
                              f"{s['file']}:{s['line']} (different file, text or logger)")
            continue
        if LEVEL_NAMES[s["level"]] not in ent["levels"]:
            ent["levels"].append(LEVEL_NAMES[s["level"]])
        ent["sites"].append([s["file"], s["line"]])
    return messages, collisions


def stats(sites):
    """Format text bytes compiled in per SPSEC_LOG_COMPILE_LEVEL (distinct literals, + NUL)."""
    out = []
    for lvl in (10, 20, 30, 40, 50):
        sel = [s for s in sites if s["level"] >= lvl]
        full = {s["format"] for s in sel if s["kind"] == "log"}
        short = {(s["short"] if s["short"] is not None else s["format"]) for s in sel if s["kind"] == "log"}
        loggers = {s["logger"] for s in sel}
        out.append({
            "compile_level": LEVEL_NAMES[lvl], "call_sites": len(sel),
            "format_bytes_full": sum(len(x) + 1 for x in full),
            "format_bytes_short": sum(len(x) + 1 for x in short),
            "loggers": len(loggers), "logger_bytes": sum(len(x) + 1 for x in loggers),
        })
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("roots", nargs="+", help="source directories or files")
    ap.add_argument("-o", "--output", help="JSON table to write")
    ap.add_argument("--tsv", help="TSV table to write (id, level, logger, file:line, format)")
    ap.add_argument("--stats", action="store_true", help="print format bytes per compile level")
    ap.add_argument("--allow-errors", action="store_true",
                    help="write the table even if some call sites cannot be resolved")
    a = ap.parse_args(argv)
    sites, errors = scan(a.roots)
    messages, collisions = build_table(sites)
    for e in errors:
        print("error: " + e, file=sys.stderr)
    for c in collisions:
        print("collision: " + c, file=sys.stderr)
    if a.stats:
        for row in stats(sites):
            print(json.dumps(row))
    print(f"{len(sites)} call sites, {len(messages)} ids, {len(collisions)} collisions, "
          f"{len(errors)} errors", file=sys.stderr)
    if collisions or (errors and not a.allow_errors):
        return 1
    table = {"version": 1,
             "hash": {"algorithm": "weighted-sum32-murmur3fmix-fold24", "file_len": HASH_FILE_LEN,
                      "text_len": HASH_TEXT_LEN},
             "messages": dict(sorted(messages.items()))}
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            json.dump(table, fh, indent=1, ensure_ascii=False)
            fh.write("\n")
    if a.tsv:
        with open(a.tsv, "w", encoding="utf-8") as fh:
            fh.write("id\tlevels\tlogger\tsites\tformat\n")
            for key, m in table["messages"].items():
                sites_s = " ".join(f"{f}:{ln}" for f, ln in m["sites"])
                fmt = m["format"].replace("\t", "\\t").replace("\n", "\\n")
                fh.write(f"{key}\t{','.join(m['levels'])}\t{m['logger']}\t{sites_s}\t{fmt}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
