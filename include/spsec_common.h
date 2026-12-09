/*
 * Copyright (c) 2026
 *
 * Hochschule Offenburg, University of Applied Sciences
 * Institute for reliable Embedded Systems
 * and Communications Electronic (ivESK)
 *
 * This file is licensed as described in the "LICENSE" file
 * included within the root folder of this work.
 */

#ifndef SPSEC_COMMON_H
#define SPSEC_COMMON_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Forward-declares SPsecCommChannel { CommChannel channel; uint8_t participant_id; }.

#define LOG_LEVEL_DEBUG 10
#define LOG_LEVEL_INFO 20
#define LOG_LEVEL_WARNING 30
#define LOG_LEVEL_ERROR 40
#define LOG_LEVEL_CRITICAL 50

extern int current_log_level;

// Logging config API. Level/formatting is portable; the sink
// (console/file/rotation) lives in platform/logging.c.
uint8_t is_first_bit_set(uint8_t byte);
uint8_t remove_first_bit(uint8_t byte);
void configure_logging(const char *log_level_ptr);
void configure_logging_file(const char *log_file_path_ptr, size_t max_file_size,
                            int max_rotated_files);
void configure_logging_structured(bool enable);
void log_message(int level, const char *name_ptr, const char *format_ptr, ...);
void logging_cleanup(void);
bool increment_bytearray(uint8_t *bytes_ptr, size_t len);

/* Constant-time byte comparison (0 == equal). Use for tag/MAC checks. */
int spsec_ct_memcmp(const void *a_ptr, const void *b_ptr, size_t length);

/* Secure explicit memory zeroization that will not be optimized out by compilers. */
void spsec_explicit_bzero(void *s_ptr, size_t len);
void format_byte_array(char *buffer_ptr, size_t buffer_size, const uint8_t *array_ptr,
                       size_t array_len);
void format_hex_string(char *buffer_ptr, size_t buffer_size, const uint8_t *array_ptr,
                       size_t array_len);

// Messages below this level are not compiled in (their strings leave the
// image); the runtime level still filters the rest. Default: all compiled in.
#ifndef SPSEC_LOG_COMPILE_LEVEL
#define SPSEC_LOG_COMPILE_LEVEL LOG_LEVEL_DEBUG
#endif

// One log message in a full and a short wording (SPSEC_LOG_SHORT) with identical format arguments
// (scripts/check_log_messages.py); with SPSEC_LOG_TAGS the full text is always used for the id.
#if defined(SPSEC_LOG_SHORT) && !(defined(SPSEC_LOG_TAGS) && SPSEC_LOG_TAGS)
#define SPSEC_MSG(full_text, short_text) short_text
#else
#define SPSEC_MSG(full_text, short_text) full_text
#endif

#if defined(SPSEC_LOG_TAGS) && SPSEC_LOG_TAGS
// Log tags (docs/LOG_TAGS.md): "<time> #<level><id> <args>", id = 24-bit hash of file name and format
// text folded at compile time; tools/log_tags.py computes the same ids for tools/log_decode.py.
#ifndef __FILE_NAME__
#error "SPSEC_LOG_TAGS needs __FILE_NAME__ (GCC 12 or later, clang 9 or later)"
#endif

// Arguments are logged as passed; kinds come from C types (3 bits each in the low bits of the second
// argument, max SPSEC_LOG_MAX_ARGS), level in bits 29..31, first argument SPSEC_LOG_HASH.
void spsec_log_tag(uint32_t hash, uint32_t kinds_level, ...);
// Never called (only inside sizeof): lets the compiler check the arguments against the format.
int spsec_log_format_check(const char *format_ptr, ...) __attribute__((format(printf, 1, 2)));

#define SPSEC_LOG_MAX_ARGS 9
#define SPSEC_LOG_KIND_INT 1u
#define SPSEC_LOG_KIND_UINT 2u
#define SPSEC_LOG_KIND_INT64 3u
#define SPSEC_LOG_KIND_UINT64 4u
#define SPSEC_LOG_KIND_STRING 5u
#define SPSEC_LOG_KIND_POINTER 6u
#define SPSEC_LOG_KIND_DOUBLE 7u
#define SPSEC_LOG_KIND_LONG (sizeof(long) > 4 ? SPSEC_LOG_KIND_INT64 : SPSEC_LOG_KIND_INT)
#define SPSEC_LOG_KIND_ULONG (sizeof(long) > 4 ? SPSEC_LOG_KIND_UINT64 : SPSEC_LOG_KIND_UINT)
#define SPSEC_LOG_KIND(x)                                                                     \
  _Generic((x), _Bool: SPSEC_LOG_KIND_INT, char: SPSEC_LOG_KIND_INT,                          \
           signed char: SPSEC_LOG_KIND_INT, unsigned char: SPSEC_LOG_KIND_INT,                \
           short: SPSEC_LOG_KIND_INT, unsigned short: SPSEC_LOG_KIND_INT,                     \
           int: SPSEC_LOG_KIND_INT, unsigned int: SPSEC_LOG_KIND_UINT,                        \
           long: SPSEC_LOG_KIND_LONG, unsigned long: SPSEC_LOG_KIND_ULONG,                    \
           long long: SPSEC_LOG_KIND_INT64, unsigned long long: SPSEC_LOG_KIND_UINT64,        \
           char *: SPSEC_LOG_KIND_STRING, const char *: SPSEC_LOG_KIND_STRING,                \
           float: SPSEC_LOG_KIND_DOUBLE, double: SPSEC_LOG_KIND_DOUBLE,                       \
           default: SPSEC_LOG_KIND_POINTER)

// Message id: SPSEC_LOG_HASH is a compile-time sum of (byte * K(position)) over text, file name and
// length (cheaper than FNV-1a); must equal log_id() in tools/log_tags.py. Needs -O1 or better to fold.
#define SPSEC_LOG_ID_FILE_LEN 32
#define SPSEC_LOG_ID_TEXT_LEN 128
#define SPSEC_LOG_PAD8 "\0\0\0\0\0\0\0\0"
#define SPSEC_LOG_PAD32 SPSEC_LOG_PAD8 SPSEC_LOG_PAD8 SPSEC_LOG_PAD8 SPSEC_LOG_PAD8
#define SPSEC_LOG_PAD128 SPSEC_LOG_PAD32 SPSEC_LOG_PAD32 SPSEC_LOG_PAD32 SPSEC_LOG_PAD32
#define SPSEC_LOG_K0(i) ((uint32_t)((i) + 1u) * 0x9E3779B1u)
#define SPSEC_LOG_KM(x) ((((x) ^ ((x) >> 15)) * 0x85EBCA77u) | 1u)
#define SPSEC_LOG_KI(i) SPSEC_LOG_KM(SPSEC_LOG_K0(i))
#define SPSEC_LOG_T(a, i, o) ((uint32_t)(unsigned char)(a)[i] * SPSEC_LOG_KI((i) + (o)))
#define SPSEC_LOG_S2(a, i, o) (SPSEC_LOG_T(a, i, o) + SPSEC_LOG_T(a, (i) + 1, o))
#define SPSEC_LOG_S4(a, i, o) (SPSEC_LOG_S2(a, i, o) + SPSEC_LOG_S2(a, (i) + 2, o))
#define SPSEC_LOG_S8(a, i, o) (SPSEC_LOG_S4(a, i, o) + SPSEC_LOG_S4(a, (i) + 4, o))
#define SPSEC_LOG_S16(a, i, o) (SPSEC_LOG_S8(a, i, o) + SPSEC_LOG_S8(a, (i) + 8, o))
#define SPSEC_LOG_S32(a, i, o) (SPSEC_LOG_S16(a, i, o) + SPSEC_LOG_S16(a, (i) + 16, o))
#define SPSEC_LOG_S64(a, i, o) (SPSEC_LOG_S32(a, i, o) + SPSEC_LOG_S32(a, (i) + 32, o))
#define SPSEC_LOG_S128(a, i, o) (SPSEC_LOG_S64(a, i, o) + SPSEC_LOG_S64(a, (i) + 64, o))
// f: __FILE_NAME__ SPSEC_LOG_PAD32, t: text SPSEC_LOG_PAD128 (arrays), n: text length
#define SPSEC_LOG_HASH(f, t, n)                                                               \
  ((uint32_t)(SPSEC_LOG_S128(t, 0, 0) + SPSEC_LOG_S32(f, 0, SPSEC_LOG_ID_TEXT_LEN) +          \
              (uint32_t)((n) & 0xFFFFu) * SPSEC_LOG_KI(SPSEC_LOG_ID_TEXT_LEN + SPSEC_LOG_ID_FILE_LEN)))
static inline uint32_t spsec_log_id(uint32_t hash) {
  hash ^= hash >> 16;
  hash *= 0x85EBCA6Bu;
  hash ^= hash >> 13;
  hash *= 0xC2B2AE35u;
  hash ^= hash >> 16;
  return (hash ^ (hash >> 24)) & 0xFFFFFFu;
}

#define SPSEC_LOG_LVL(level) (((uint32_t)(level) / 10u) << 29)
#define SPSEC_LOG_CAT(a, b) SPSEC_LOG_CAT_(a, b)
#define SPSEC_LOG_CAT_(a, b) a##b
// Number of arguments after the format (0..SPSEC_LOG_MAX_ARGS); the format counts in
// __VA_ARGS__, so no empty variadic list is needed (-Wpedantic clean).
#define SPSEC_LOG_NARG(...) SPSEC_LOG_NARG_(__VA_ARGS__, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0)
#define SPSEC_LOG_NARG_(f, a1, a2, a3, a4, a5, a6, a7, a8, a9, n, ...) n
#define SPSEC_LOG_K(x, s) (SPSEC_LOG_KIND(x) << (s))
#define SPSEC_LOG_EMIT_0(h, l, f) spsec_log_tag(h, l)
#define SPSEC_LOG_EMIT_1(h, l, f, a) spsec_log_tag(h, l | SPSEC_LOG_K(a, 0), a)
#define SPSEC_LOG_EMIT_2(h, l, f, a, b) spsec_log_tag(h, l | SPSEC_LOG_K(a, 0) | SPSEC_LOG_K(b, 3), a, b)
#define SPSEC_LOG_EMIT_3(h, l, f, a, b, c)                                                     \
  spsec_log_tag(h, l | SPSEC_LOG_K(a, 0) | SPSEC_LOG_K(b, 3) | SPSEC_LOG_K(c, 6), a, b, c)
#define SPSEC_LOG_EMIT_4(h, l, f, a, b, c, d)                                                  \
  spsec_log_tag(h, l | SPSEC_LOG_K(a, 0) | SPSEC_LOG_K(b, 3) | SPSEC_LOG_K(c, 6) |               \
                       SPSEC_LOG_K(d, 9), a, b, c, d)
#define SPSEC_LOG_EMIT_5(h, l, f, a, b, c, d, e)                                               \
  spsec_log_tag(h, l | SPSEC_LOG_K(a, 0) | SPSEC_LOG_K(b, 3) | SPSEC_LOG_K(c, 6) |               \
                       SPSEC_LOG_K(d, 9) | SPSEC_LOG_K(e, 12), a, b, c, d, e)
#define SPSEC_LOG_EMIT_6(h, l, f, a, b, c, d, e, g)                                            \
  spsec_log_tag(h, l | SPSEC_LOG_K(a, 0) | SPSEC_LOG_K(b, 3) | SPSEC_LOG_K(c, 6) |               \
                       SPSEC_LOG_K(d, 9) | SPSEC_LOG_K(e, 12) | SPSEC_LOG_K(g, 15), a, b, c, d, e, g)
#define SPSEC_LOG_EMIT_7(h, l, f, a, b, c, d, e, g, i)                                         \
  spsec_log_tag(h, l | SPSEC_LOG_K(a, 0) | SPSEC_LOG_K(b, 3) | SPSEC_LOG_K(c, 6) |               \
                       SPSEC_LOG_K(d, 9) | SPSEC_LOG_K(e, 12) | SPSEC_LOG_K(g, 15) |               \
                       SPSEC_LOG_K(i, 18), a, b, c, d, e, g, i)
#define SPSEC_LOG_EMIT_8(h, l, f, a, b, c, d, e, g, i, j)                                      \
  spsec_log_tag(h, l | SPSEC_LOG_K(a, 0) | SPSEC_LOG_K(b, 3) | SPSEC_LOG_K(c, 6) |               \
                       SPSEC_LOG_K(d, 9) | SPSEC_LOG_K(e, 12) | SPSEC_LOG_K(g, 15) |               \
                       SPSEC_LOG_K(i, 18) | SPSEC_LOG_K(j, 21), a, b, c, d, e, g, i, j)
#define SPSEC_LOG_EMIT_9(h, l, f, a, b, c, d, e, g, i, j, k)                                   \
  spsec_log_tag(h, l | SPSEC_LOG_K(a, 0) | SPSEC_LOG_K(b, 3) | SPSEC_LOG_K(c, 6) |               \
                       SPSEC_LOG_K(d, 9) | SPSEC_LOG_K(e, 12) | SPSEC_LOG_K(g, 15) |               \
                       SPSEC_LOG_K(i, 18) | SPSEC_LOG_K(j, 21) | SPSEC_LOG_K(k, 24),               \
                a, b, c, d, e, g, i, j, k)
// One tagged message: format (first of __VA_ARGS__) and file name only feed the id; name is
// only evaluated for "used" (the decoder gets the logger name from the table).
#define SPSEC_LOG_TAGGED(level, name, ...)                                                    \
  do {                                                                                        \
    static const char spsec_log_file_[] = __FILE_NAME__ SPSEC_LOG_PAD32;                      \
    static const char spsec_log_text_[] = SPSEC_LOG_FIRST(__VA_ARGS__) SPSEC_LOG_PAD128;      \
    (void)(name);                                                                             \
    (void)sizeof(spsec_log_format_check(__VA_ARGS__));                                        \
    SPSEC_LOG_RECORD(level, __VA_ARGS__);                                                     \
    SPSEC_LOG_CAT(SPSEC_LOG_EMIT_, SPSEC_LOG_NARG(__VA_ARGS__))                               \
    (SPSEC_LOG_HASH(spsec_log_file_, spsec_log_text_, sizeof(SPSEC_LOG_FIRST(__VA_ARGS__)) - 1), \
     SPSEC_LOG_LVL(level), __VA_ARGS__);                                                      \
  } while (0)
#define SPSEC_LOG_FIRST(...) SPSEC_LOG_FIRST_(__VA_ARGS__, 0)
// Test builds only (SPSEC_LOG_TAGS_RECORD): each call site records "<file>\x1f<line>\x1f<level>\x1f<format>"
// in section spsec_log_records, compared by tools/tests/test_log_tags.py.
#if defined(SPSEC_LOG_TAGS_RECORD) && SPSEC_LOG_TAGS_RECORD
#define SPSEC_LOG_STR(x) SPSEC_LOG_STR_(x)
#define SPSEC_LOG_STR_(x) #x
#define SPSEC_LOG_RECORD(level, ...)                                                          \
  do {                                                                                        \
    __attribute__((used, section("spsec_log_records"))) static const char spsec_log_rec_[] =  \
        __FILE_NAME__ "\x1f" SPSEC_LOG_STR(__LINE__) "\x1f" SPSEC_LOG_STR(level) "\x1f"       \
        SPSEC_LOG_FIRST(__VA_ARGS__);                                                         \
  } while (0)
#else
#define SPSEC_LOG_RECORD(level, ...) ((void)0)
#endif
#define SPSEC_LOG_FIRST_(f, ...) "" f
#define SPSEC_LOG_CALL(level, name, ...) SPSEC_LOG_TAGGED(level, name, __VA_ARGS__)
#else
#define SPSEC_LOG_CALL(level, name, ...) log_message(level, name, __VA_ARGS__)
#endif

// do/while(0)-wrapped to avoid dangling-else bugs at call sites.
#define LOG_DEBUG(name, ...)                                                   \
  do {                                                                         \
    if (LOG_LEVEL_DEBUG >= SPSEC_LOG_COMPILE_LEVEL && current_log_level <= LOG_LEVEL_DEBUG) \
      SPSEC_LOG_CALL(LOG_LEVEL_DEBUG, name, __VA_ARGS__);                      \
  } while (0)
#define LOG_INFO(name, ...)                                                    \
  do {                                                                         \
    if (LOG_LEVEL_INFO >= SPSEC_LOG_COMPILE_LEVEL && current_log_level <= LOG_LEVEL_INFO) \
      SPSEC_LOG_CALL(LOG_LEVEL_INFO, name, __VA_ARGS__);                       \
  } while (0)
#define LOG_WARNING(name, ...)                                                 \
  do {                                                                         \
    if (LOG_LEVEL_WARNING >= SPSEC_LOG_COMPILE_LEVEL && current_log_level <= LOG_LEVEL_WARNING) \
      SPSEC_LOG_CALL(LOG_LEVEL_WARNING, name, __VA_ARGS__);                    \
  } while (0)
#define LOG_ERROR(name, ...)                                                   \
  do {                                                                         \
    if (LOG_LEVEL_ERROR >= SPSEC_LOG_COMPILE_LEVEL && current_log_level <= LOG_LEVEL_ERROR) \
      SPSEC_LOG_CALL(LOG_LEVEL_ERROR, name, __VA_ARGS__);                      \
  } while (0)
#define LOG_CRITICAL(name, ...)                                                \
  do {                                                                         \
    if (LOG_LEVEL_CRITICAL >= SPSEC_LOG_COMPILE_LEVEL && current_log_level <= LOG_LEVEL_CRITICAL) \
      SPSEC_LOG_CALL(LOG_LEVEL_CRITICAL, name, __VA_ARGS__);                   \
  } while (0)

// A message followed by a formatted byte array; with SPSEC_LOG_TAGS the message (a string
// literal) becomes part of the format "<message> %s", so it leaves the image as well.
#if defined(SPSEC_LOG_TAGS) && SPSEC_LOG_TAGS
#define SPSEC_LOG_ARRAY_CALL(level, name, message, buffer)                                    \
  SPSEC_LOG_TAGGED(level, name, message " %s", buffer)
#else
#define SPSEC_LOG_ARRAY_CALL(level, name, message, buffer)                                    \
  log_message(level, name, "%s %s", message, buffer)
#endif

#define LOG_ARRAY(LEVEL_MACRO, name, message, array, len)                      \
  do {                                                                         \
    if (LEVEL_MACRO >= SPSEC_LOG_COMPILE_LEVEL && current_log_level <= LEVEL_MACRO) { \
      char array_buffer[256];                                                  \
      format_byte_array(array_buffer, sizeof(array_buffer), array, len);       \
      SPSEC_LOG_ARRAY_CALL(LEVEL_MACRO, name, message, array_buffer);          \
    }                                                                          \
  } while (0)

#define LOG_DEBUG_ARRAY(name, message, array, len)                             \
  LOG_ARRAY(LOG_LEVEL_DEBUG, name, message, array, len)

#define LOG_INFO_ARRAY(name, message, array, len)                              \
  LOG_ARRAY(LOG_LEVEL_INFO, name, message, array, len)

#define LOG_HEX(LEVEL_MACRO, name, message, array, len)                        \
  do {                                                                         \
    if (LEVEL_MACRO >= SPSEC_LOG_COMPILE_LEVEL && current_log_level <= LEVEL_MACRO) { \
      char hex_buffer[256];                                                    \
      format_hex_string(hex_buffer, sizeof(hex_buffer), array, len);           \
      SPSEC_LOG_ARRAY_CALL(LEVEL_MACRO, name, message, hex_buffer);            \
    }                                                                          \
  } while (0)

#define LOG_DEBUG_HEX(name, message, array, len)                               \
  LOG_HEX(LOG_LEVEL_DEBUG, name, message, array, len)

#define LOG_INFO_HEX(name, message, array, len)                                \
  LOG_HEX(LOG_LEVEL_INFO, name, message, array, len)

// Compile-time guard: set SPSEC_LOG_SECRETS=1 to log keys/salts/tags/plaintext.
// Disabled by default for production builds.
#ifndef SPSEC_LOG_SECRETS
#define SPSEC_LOG_SECRETS 0
#endif

#define LOG_SECRET(name, message, array, len)                                  \
  do {                                                                         \
    if (SPSEC_LOG_SECRETS && LOG_LEVEL_DEBUG >= SPSEC_LOG_COMPILE_LEVEL && current_log_level <= LOG_LEVEL_DEBUG) { \
      char array_buffer[256];                                                  \
      format_byte_array(array_buffer, sizeof(array_buffer), array, len);       \
      SPSEC_LOG_ARRAY_CALL(LOG_LEVEL_DEBUG, name, message, array_buffer);      \
    }                                                                          \
  } while (0)

#endif