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
"""Log tag decoder (docs/LOG_TAGS.md).

Reads a log written with SPSEC_LOG_TAGS ("<time> #<level><id> <args>") and prints every tag line
as the full text line the same firmware prints without tags ("<time> - LEVEL - logger - text").
Lines that are no tag lines pass unchanged.

    python3 tools/log_decode.py --table build/log_tags.json [FILE ...]      (default: stdin)
    python3 tools/log_decode.py --src common spsec_participant ... < serial.log
    cat /dev/ttyACM0 | python3 tools/log_decode.py --table log_tags.json

--short prints the short wording of SPSEC_MSG(full, short) messages (as SPSEC_LOG_SHORT
builds print them); --target lp64 for logs of a 64-bit Linux build (sizes of long, size_t).
"""
import argparse
import json
import os
import re
import sys

LEVEL_NAMES = {"D": "DEBUG", "I": "INFO", "W": "WARNING", "E": "ERROR", "C": "CRITICAL"}
TAG_RE = re.compile(r"(?P<ts>[^\s#]+) #(?P<lvl>[DIWEC])(?P<id>[0-9a-f]{6})"
                    r"(?P<args>(?: (?:\"(?:[^\"\\]|\\.)*\"|[^ \"]+))*)[ \r]*$")
ARG_RE = re.compile(r" (\"(?:[^\"\\]|\\.)*\"|[^ \"]+)")
TARGETS = {"ilp32": {"long": 32, "size_t": 32, "nil": "0x0"},
           "lp64": {"long": 64, "size_t": 64, "nil": "(nil)"}}


class Missing:
    pass


MISSING = Missing()


def parse_arg(tok):
    """('s', text) | ('i', int) | ('f', bits) | ('?', token)."""
    if tok.startswith('"'):
        body = tok[1:-1]
        out = bytearray()
        i = 0
        while i < len(body):
            if body[i] == "\\" and i + 1 < len(body):
                if body[i + 1] == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", body[i + 2:i + 4] or ""):
                    out.append(int(body[i + 2:i + 4], 16))
                    i += 4
                    continue
                out += body[i + 1].encode()
                i += 2
                continue
            out += body[i].encode()
            i += 1
        return ("s", out.decode("utf-8", "replace"))
    if tok.startswith("~") and re.fullmatch(r"~[0-9a-f]+", tok):
        return ("f", int(tok[1:], 16))
    if re.fullmatch(r"-?[0-9a-f]+", tok):
        return ("i", -int(tok[1:], 16) if tok.startswith("-") else int(tok, 16))
    return ("?", tok)


def as_int(arg, bits, signed):
    """The value a va_arg of that width and signedness reads (two's complement truncation)."""
    if arg is MISSING:
        return None
    kind, v = arg
    if kind == "f":
        v = v
    elif kind != "i":
        return None
    v &= (1 << bits) - 1
    if signed and v >> (bits - 1):
        v -= 1 << bits
    return v


def pad(digits, width, zero):
    return ("0" if zero else " ") * max(0, width - len(digits)) + digits


def c_width_format(v, width, zero):
    """vsnprintf("%[0]<width>ld", v) (build_width_format in spsec_common.c)."""
    s = str(abs(v))
    if v < 0:
        return ("-" + s.rjust(width - 1, "0")) if zero else ("-" + s).rjust(width)
    return s.rjust(width, "0" if zero else " ")


def render(fmt, args, target="ilp32"):
    """print_formatted_message() of common/spsec_common.c, applied to decoded arguments."""
    t = TARGETS[target]
    it = iter(args)

    def nxt():
        return next(it, MISSING)

    out = []
    i, n = 0, len(fmt)
    while i < n:
        if fmt[i] != "%":
            j = fmt.find("%", i)
            j = n if j < 0 else j
            out.append(fmt[i:j])
            i = j
            continue
        i += 1
        if i < n and fmt[i] == "%":
            out.append("%")
            i += 1
            continue
        zero, width = False, 0
        if i < n and fmt[i] == "0":
            zero = True
            i += 1
        while i < n and "0" <= fmt[i] <= "9":
            width = width * 10 + ord(fmt[i]) - 48
            i += 1
        is_z = is_l = is_ll = False
        if i < n and fmt[i] == "z":
            is_z = True
            i += 1
        if i < n and fmt[i] == "l":
            is_l = True
            i += 1
            if i < n and fmt[i] == "l":
                is_ll = True
                i += 1
        spec = ""
        if i < n:
            spec = fmt[i]
            i += 1
        if spec in "duxXpsc" and spec:
            a = nxt()
        if spec == "d":
            bits = 64 if is_ll else (t["long"] if is_l else 32)
            v = as_int(a, bits, True)
            if v is None:
                out.append(bad(a))
            elif is_ll:
                digits = str(abs(v))
                nd = len(digits) + (1 if v < 0 else 0)
                s = ""
                if v < 0 and zero:
                    s += "-"
                s += ("0" if zero else " ") * max(0, width - nd)
                if v < 0 and not zero:
                    s += "-"
                out.append(s + digits)
            elif width > 0:
                out.append(c_width_format(v, width, zero))
            else:
                out.append(str(v))
        elif spec == "u":
            bits = t["size_t"] if is_z else (64 if is_ll else (t["long"] if is_l else 32))
            v = as_int(a, bits, False)
            if v is None:
                out.append(bad(a))
            elif is_z or is_ll:
                out.append(pad(str(v), width, zero))
            elif width > 0:
                out.append(c_width_format(v, width, zero))
            else:
                out.append(str(v))
        elif spec in ("x", "X"):
            bits = 64 if is_ll else (t["long"] if is_l else 32)
            v = as_int(a, bits, False)
            if v is None:
                out.append(bad(a))
            else:
                digits = format(v, "X" if spec == "X" else "x")
                out.append(pad(digits, width, zero))
        elif spec == "p":
            v = as_int(a, 64, False)
            if v is None:
                out.append(bad(a))
            else:
                out.append(t["nil"] if v == 0 else "0x" + format(v, "x"))
        elif spec == "s":
            if a is not MISSING and a[0] == "s":
                out.append(a[1])
            else:
                out.append(bad(a))
        elif spec == "c":
            v = as_int(a, 32, True)
            out.append(bad(a) if v is None else chr(v & 0xFF))
        else:
            out.append("%")
            if spec:
                out.append(spec)
    return "".join(out)


def bad(a):
    if a is MISSING:
        return "<missing>"
    return "<" + str(a[1]) + ">"


class Decoder:
    def __init__(self, table, short=False, target="ilp32"):
        self.messages = table["messages"]
        self.short = short
        self.target = target

    @classmethod
    def from_file(cls, path, **kw):
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh), **kw)

    @classmethod
    def from_sources(cls, roots, **kw):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import log_tags  # noqa: E402
        sites, errors = log_tags.scan(roots)
        messages, collisions = log_tags.build_table(sites)
        for e in errors + collisions:
            print("log_decode: " + e, file=sys.stderr)
        return cls({"messages": messages}, **kw)

    def decode_line(self, line):
        """The full text line of one tag line; other lines unchanged."""
        line = line.rstrip("\n")
        m = TAG_RE.search(line)
        if not m:
            return line
        msg = self.messages.get(m.group("id"))
        if msg is None:
            return line + "  [log_decode: unknown id " + m.group("id") + "]"
        fmt = msg["short"] if (self.short and msg.get("short") is not None) else msg["format"]
        args = [parse_arg(t) for t in ARG_RE.findall(m.group("args"))]
        text = render(fmt, args, self.target)
        return (line[:m.start()] + m.group("ts") + " - " + LEVEL_NAMES[m.group("lvl")] + " - "
                + msg["logger"] + " - " + text)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--table", help="table written by tools/log_tags.py (log_tags.json)")
    src.add_argument("--src", nargs="+", metavar="ROOT", help="scan these source roots instead")
    ap.add_argument("--short", action="store_true", help="short wording of SPSEC_MSG messages")
    ap.add_argument("--target", choices=sorted(TARGETS), default="ilp32",
                    help="data model of the firmware (default ilp32: LPC55S16)")
    ap.add_argument("files", nargs="*", help="log files (default: stdin)")
    a = ap.parse_args(argv)
    kw = {"short": a.short, "target": a.target}
    d = Decoder.from_file(a.table, **kw) if a.table else Decoder.from_sources(a.src, **kw)
    streams = [open(f, encoding="utf-8", errors="replace") for f in a.files] or [
        open(sys.stdin.fileno(), encoding="utf-8", errors="replace", closefd=False)]
    try:
        for s in streams:
            for line in s:
                sys.stdout.write(d.decode_line(line) + "\n")
                sys.stdout.flush()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
