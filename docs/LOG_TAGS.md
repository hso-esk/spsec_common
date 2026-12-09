# Log tags (SPSEC_LOG_TAGS)

Flash is tight on the LPC55S16 board (the participant image fills 99.9 % of its 97 KB slot).
Most of the space the log costs is its text: about 14 KB of format strings at
SPSEC_LOG_COMPILE_LEVEL=WARNING, plus the logger names and the formatter. With
`SPSEC_LOG_TAGS=1` a log message is written as a short tag: the message id and its arguments.
The texts stay in the sources and in a table on the PC. `tools/log_decode.py` prints the full
line from that table. Nothing is lost: level, logger, file, format and every argument value can
be read back.

The Linux build leaves `SPSEC_LOG_TAGS` undefined by default and logs full text exactly as
before. The board build turns it on (CMake option `SPSEC_LOG_TAGS`, default ON in
canopens_participant_lpc55s16).

## Line format

```
<time> #<L><id> [<arg> ...]
12.362868 #I3fb1a0 1a020c79 8
```

* `<time>`: what `platform_time_format()` prints before its first `" - "` (board: seconds.microseconds
  since start; Linux: HH:MM:SS.uuuuuu).
* `<L>`: level, one of `D I W E C` (DEBUG ... CRITICAL).
* `<id>`: 6 hex digits, the 24-bit message id (below).
* `<arg>`: one field per argument after the format, in call order. The field's form comes from
  the C type of the argument (`_Generic`), not from the format, so a wrong conversion in a
  format garbles one field, never the rest of the line:
  * integers and pointers: hex without `0x`, `-` before negative signed values. 64-bit types
    (`long long`, `uint64_t`, `long` and `size_t` on LP64) are sent in full;
  * strings: in double quotes, the bytes `"` and `\` and bytes outside 0x20..0x7e as `\xHH`.
    Run-time strings (state names, buffers formatted with `format_byte_array`, record names) are
    sent verbatim: they carry information the table cannot hold;
  * `double`: `~` and the 64 bits in hex (no call site uses one today).

The decoder applies the format with the semantics of `print_formatted_message()` in
`spsec_common.c` (not the C library's printf): `%d %u %x %X` with `0` flag and width, `l`,
`ll`, `z`, `%s`, `%c`, `%p`, `%%`; any other conversion (`%i`, `%.*s`, `%-5d`, ...) is
printed as `%` and the character after it, as the formatter does. The decoded line is
`<time> - <LEVEL> - <logger> - <text>`, the line the same firmware prints without tags.

## Message id

```
SPSEC_LOG_HASH = sum(text[i] * K(i), i < 128) + sum(file[j] * K(128 + j), j < 32) + len(text) * K(160)  (mod 2^32)
K(i)           = ((x ^ (x >> 15)) * 0x85EBCA77) | 1,  x = (i + 1) * 0x9E3779B1      (mod 2^32)
id             = murmur3_fmix32(SPSEC_LOG_HASH), folded to 24 bits (h ^ h >> 24) & 0xFFFFFF
```

`text` is the format string (for `LOG_*_ARRAY`, `LOG_*_HEX`, `LOG_SECRET`: `message " %s"`),
`file` is `__FILE_NAME__` (the base name, not the build path). For `SPSEC_MSG(full, short)` the id
is computed from the full text in tag builds, whatever `SPSEC_LOG_SHORT` says; `--short` makes
the decoder print the short wording.

Why a hash and not a counter in a checked-in table:

* The source stays the single source of truth. No id is written next to the 700 call sites, and
  there is no table to keep in sync across the five repositories that share these macros
  (spsec_common, spsec_participant, spsec_can_protocol, the platforms, the firmware).
* Ids do not depend on line numbers or on the order of files: moving code, adding messages or
  building another configuration does not change any other id. The same source gives the same
  table on every PC, and one table decodes all builds of the same sources (build/, build-ab/,
  any SPSEC_LOG_COMPILE_LEVEL).
* An id changes only when its own text or file name changes, which is when the message changed.

Collisions are checked, not assumed away: `tools/log_tags.py` fails (exit 1, no table) when two
different messages (file, text or logger differ) get the same id. With n = 800 messages the chance
of a collision is about n^2 / 2^25 = 2 % for 24 bits (it would be about 99 % for 16 bits, which is
why the id has 24 bits). If one happens, rewording one message fixes it. The same message text
used at several places of one file shares one id (same text, same decoded line).

The compiler folds the hash to a constant: the text is only in a `static const` array whose
elements are read with constant indices, so the array disappears (-O1, -Os and above; -O0 computes
the same id at run time and keeps the text). The hash is a sum because a sum folds as a balanced
tree: a byte-serial hash (FNV-1a) needed about 20 MB of compiler memory per call site, this one
about 1 MB. `spsec_log_id()` does the final mix at run time (a few instructions in
`spsec_log_tag()`).

## Type checking

`spsec_log_format_check()` is declared with `__attribute__((format(printf, 1, 2)))` and used
only inside `sizeof`: it is never called, emits no code, and lets the compiler check every call's
arguments against the full format. The full-text path (`log_message`) has no format attribute,
so tag builds are the first to show these warnings: the board build shows 58 `-Wformat`
warnings, all `%u`/`%x`/`%X`/`%d` with a `uint32_t` argument, which is `unsigned long` on
arm-none-eabi. They are harmless for both paths (32-bit values, and tags carry the argument's own
width) but they are real format/type mismatches.

## Tools

```
python3 tools/log_tags.py ROOT... [-o log_tags.json] [--tsv log_tags.tsv] [--stats]
python3 tools/log_decode.py --table log_tags.json [--short] [--target ilp32|lp64] [FILE...]
python3 tools/log_decode.py --src common spsec_participant spsec_can_protocol platform src < serial.log
python3 -m unittest discover -s tools/tests -v
```

The generator scans `.c` and `.h` files (skipping build*, external, tests, ...) for
`LOG_DEBUG` ... `LOG_CRITICAL`, `LOG_*_ARRAY`, `LOG_*_HEX`, `LOG_SECRET`; formats must be string
literals or `SPSEC_MSG(...)` of string literals, logger names a string literal or a
`static const char *x = "..."` of the same file. It fails on anything it cannot resolve. The board
build writes `<build>/log_tags.json` on every build (custom target `spsec_log_tags`).

`log_decode.py` reads a serial log, a file or stdin and passes lines that are no tag lines
unchanged, so it can sit in every log pipe (`cat /dev/ttyACM1 | log_decode.py --table ...`).
Unknown ids are kept and marked `[log_decode: unknown id ...]` (table of other sources).

## Tests (tools/tests/test_log_tags.py)

* every call site resolves and gets a unique id (no collisions);
* the C macro `SPSEC_LOG_HASH` + `spsec_log_id()` and `log_tags.log_id()` agree for every message;
* round trip: every format of the scanned sources plus edge cases, each with two argument sets,
  is compiled twice with the real `spsec_common.c` (tags off, tags on); the decoded tag output
  must be byte-identical to the full-text output;
* with `SPSEC_LOG_TAGS_RECORD=1`, every compiled call site also leaves "file, line, level,
  format" in the section `spsec_log_records` of the executable (host test builds only, never on
  the board); `SPSEC_LOG_TAGS_RECORD_ELF` names such executables and the test checks that each
  record is in the table with the same text (what the compiler saw = what the decoder uses).

`SPSEC_LOG_TAGS_ROOTS` (path list) points the tests at a whole participant checkout
(common, spsec_participant, spsec_can_protocol, platform, src).

## Limits

* Messages longer than 128 bytes are hashed over their first 128 bytes and their length;
  the generator's collision check covers the rest.
* A tag line is still printed in one piece of at most 64 bytes at a time into the platform log
  sink; a line is about 2.4 times shorter than its text (measured on a board log), which also
  shortens the time the UART spends per message.
* The table must come from the same sources as the image. Ids of unchanged messages stay valid
  across versions, so an older table decodes everything except new or changed messages.
