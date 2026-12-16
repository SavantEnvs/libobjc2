/*
 * Shared helpers for the libobjc2 fuzz harnesses: a byte reader over the
 * fuzzer input, a generator of well-formed Objective-C type encodings, and a
 * long-lived root class that every per-input class derives from.
 *
 * Type encodings: the runtime's encoding parser (encoding2.c) is specified to
 * receive compiler-style encodings; it calls abort() on any character it does
 * not know (encoding2.c sizeof_type/alignof_type) and walks unterminated
 * struct/union/quoted names without a bound.  Every runtime entry point that
 * takes a "types" string (class_addMethod, sel_registerTypedName_np, ...)
 * documents it as an Objective-C type encoding, so the harnesses build such
 * encodings from the input bytes with gen_type() rather than passing raw bytes.
 */
#ifndef LIBOBJC2_FUZZ_COMMON_H
#define LIBOBJC2_FUZZ_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <objc/runtime.h>
#include <objc/encoding.h>

typedef struct
{
	const uint8_t *data;
	size_t size;
	size_t pos;
} fuzz_reader;

static inline int fr_empty(const fuzz_reader *r) { return r->pos >= r->size; }

static inline uint8_t fr_u8(fuzz_reader *r)
{
	return fr_empty(r) ? 0 : r->data[r->pos++];
}

/* Copy up to `max` bytes (stopping at a NUL in the input) into a fresh,
 * NUL-terminated heap string. */
static inline char *fr_str(fuzz_reader *r, size_t max)
{
	size_t start = r->pos, len = 0;
	while (r->pos < r->size && len < max && r->data[r->pos] != 0)
	{
		r->pos++;
		len++;
	}
	if (r->pos < r->size && r->data[r->pos] == 0) { r->pos++; }
	char *s = malloc(len + 1);
	memcpy(s, r->data + start, len);
	s[len] = 0;
	return s;
}

/* ---- type-encoding generator ------------------------------------------- */

typedef struct
{
	char *buf;
	size_t len, cap;
} sbuf;

static inline void sb_putc(sbuf *b, char c)
{
	if (b->len + 2 > b->cap)
	{
		b->cap = b->cap ? b->cap * 2 : 64;
		b->buf = realloc(b->buf, b->cap);
	}
	b->buf[b->len++] = c;
	b->buf[b->len] = 0;
}

static inline void sb_puts(sbuf *b, const char *s)
{
	while (*s) { sb_putc(b, *s++); }
}

static inline void sb_putnum(sbuf *b, unsigned n)
{
	char tmp[16];
	snprintf(tmp, sizeof(tmp), "%u", n);
	sb_puts(b, tmp);
}

/* A name for a struct/union/quoted field: letters/digits/underscore only, so
 * it never contains the delimiters the parser scans for ('=', '"', '}', ')'). */
static inline void gen_ident(fuzz_reader *r, sbuf *b)
{
	static const char alpha[] =
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
	unsigned n = fr_u8(r) % 6;
	if (n == 0) { sb_putc(b, '?'); return; }
	for (unsigned i = 0; i < n; i++)
	{
		sb_putc(b, alpha[fr_u8(r) % (sizeof(alpha) - 1)]);
	}
}

static const char fuzz_prims[] = "cislqCISLQfdDB*#:@";
static const char fuzz_cprims[] = "cislqCISLQfdD"; /* allowed after 'j' */
static const char fuzz_quals[] = "rnNoORV";

static void gen_type_inner(fuzz_reader *r, sbuf *b, int depth, int allow_void);

static inline void gen_fields(fuzz_reader *r, sbuf *b, int depth, char end)
{
	/* at least one member: empty aggregates are a GNU extension with no
	 * defined alignment (objc_aligned_size divides by it) */
	unsigned n = 1 + fr_u8(r) % 4;
	int named = fr_u8(r) & 1;
	for (unsigned i = 0; i < n; i++)
	{
		if (named)
		{
			sb_putc(b, '"');
			gen_ident(r, b);
			sb_putc(b, '"');
		}
		gen_type_inner(r, b, depth + 1, 0);
	}
	sb_putc(b, end);
}

static void gen_type_inner(fuzz_reader *r, sbuf *b, int depth, int allow_void)
{
	uint8_t q = fr_u8(r);
	if ((q & 0xc0) == 0xc0) { sb_putc(b, fuzz_quals[q % (sizeof(fuzz_quals) - 1)]); }
	uint8_t c = fr_u8(r);
	unsigned kind = c % 16;
	if (depth > 6 && kind >= 9) { kind = 0; }
	switch (kind)
	{
		default:
			sb_putc(b, fuzz_prims[fr_u8(r) % (sizeof(fuzz_prims) - 1)]);
			break;
		case 1:
			sb_putc(b, allow_void ? 'v' : 'i'); /* void: return types and pointees */
			break;
		case 2:
			sb_puts(b, "@?");
			break;
		case 3:
			sb_putc(b, 'j');
			sb_putc(b, fuzz_cprims[fr_u8(r) % (sizeof(fuzz_cprims) - 1)]);
			break;
		case 4:
			sb_putc(b, 'b');
			sb_putnum(b, fr_u8(r));
			sb_putc(b, fuzz_cprims[fr_u8(r) % (sizeof(fuzz_cprims) - 1)]);
			sb_putnum(b, fr_u8(r) % 65);
			break;
		case 5:
			sb_putc(b, '#');
			break;
		case 6:
			sb_puts(b, "@\"");
			gen_ident(r, b);
			sb_putc(b, '"');
			break;
		case 9:
		case 10:
			sb_putc(b, '^');
			gen_type_inner(r, b, depth + 1, 2);
			break;
		case 11:
			sb_putc(b, '[');
			sb_putnum(b, fr_u8(r) % 17);
			gen_type_inner(r, b, depth + 1, 0);
			sb_putc(b, ']');
			break;
		case 12:
		case 13:
			sb_putc(b, '{');
			gen_ident(r, b);
			sb_putc(b, '=');
			gen_fields(r, b, depth, '}');
			break;
		case 14:
			sb_putc(b, '(');
			gen_ident(r, b);
			sb_putc(b, '=');
			gen_fields(r, b, depth, ')');
			break;
		case 15:
			/* opaque struct {name}: an incomplete type, so only as a pointee */
			if (allow_void != 2)
			{
				sb_putc(b, 'i');
				break;
			}
			sb_putc(b, '{');
			gen_ident(r, b);
			sb_putc(b, '}');
			break;
	}
}

/* One complete type encoding (heap string, caller frees). allow_void: 0 = a
 * complete data type, 1 = also void (return types), 2 = also incomplete types
 * (pointees). */
static inline char *gen_type(fuzz_reader *r, int allow_void)
{
	sbuf b = {0};
	gen_type_inner(r, &b, 0, allow_void);
	return b.buf;
}

/* Remove '@"Name"' quoted class names: the selector table asserts that typed
 * selectors never carry them (selector_table.cc: the compiler strips them). */
static inline void strip_quoted_class(char *t)
{
	/* repeat: removing one name can join an '@' to a following quoted
	 * struct field name */
	while (strstr(t, "@\""))
	{
		char *w = t;
		for (char *p = t; *p;)
		{
			if (p[0] == '@' && p[1] == '"')
			{
				*w++ = '@';
				p += 2;
				while (*p && *p != '"') { p++; }
				if (*p) { p++; }
				continue;
			}
			*w++ = *p++;
		}
		*w = 0;
	}
}

/* A method signature: return type, then self (@) and _cmd (:), then up to six
 * more arguments, each followed by an optional frame offset. */
static inline char *gen_method_types(fuzz_reader *r)
{
	sbuf b = {0};
	gen_type_inner(r, &b, 0, 1);
	if (fr_u8(r) & 1) { sb_putnum(&b, fr_u8(r)); }
	sb_puts(&b, "@0:8");
	unsigned n = fr_u8(r) % 7;
	for (unsigned i = 0; i < n; i++)
	{
		gen_type_inner(r, &b, 1, 0);
		if (fr_u8(r) & 1) { sb_putnum(&b, 16 + 8 * i); }
	}
	/* method types register a typed selector, which must not carry them */
	strip_quoted_class(b.buf);
	return b.buf;
}

/* ---- root class ---------------------------------------------------------- */

static Class fuzz_root_class;
static unsigned long fuzz_name_counter;

static inline Class fuzz_root(void)
{
	if (fuzz_root_class == Nil)
	{
		/* One root class for the whole process; roots are never disposed. */
		fuzz_root_class = objc_allocateClassPair(Nil, "FuzzRoot", 0);
		objc_registerClassPair(fuzz_root_class);
	}
	return fuzz_root_class;
}

/* Per-input class names.  The counter is reset at the start of every input
 * (fuzz_reset_names), so a given input always produces the same names and a
 * crasher replays alone exactly as it ran in the campaign.  Names can repeat
 * across inputs because every class an input creates is disposed before it
 * returns, and objc_disposeClassPair removes it from the class table. */
static inline void fuzz_reset_names(void) { fuzz_name_counter = 0; }

static inline void fuzz_unique_name(char *buf, size_t len, const char *prefix)
{
	snprintf(buf, len, "%s%lu", prefix, ++fuzz_name_counter);
}

static id fuzz_imp(id self, SEL _cmd, ...)
{
	(void)_cmd;
	return self;
}

#endif
