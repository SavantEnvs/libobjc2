/*
 * Selector table: input-supplied selector names registered untyped and with
 * generated type encodings (selector_table.cc, its typed-selector lists, dtable
 * resizing), then every query API and a method lookup on a per-input class
 * (sendmsg2.c / dtable.c).
 *
 * Kept across inputs on purpose: registered selectors (the runtime cannot
 * unregister them) and the root class.  A selector name's list of types only
 * grows, and sel_copyTypes_np / sel_copyTypedSelectors_np read the whole list,
 * so every name is prefixed with an FNV-1a hash of the whole input: different
 * inputs register disjoint names, the same input always gets the same names,
 * and no input can see types an earlier one registered.  The per-input class
 * is disposed before returning, and class names restart per input.  Quoted class names ('@"Name"') are stripped from the types: the
 * selector table asserts they never reach it, as the compiler removes them.
 */
#include "fuzz_common.h"

#define MAXSELS 16

static uint64_t fnv1a64(const uint8_t *p, size_t n)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	for (size_t i = 0; i < n; i++)
	{
		h ^= p[i];
		h *= 0x100000001b3ULL;
	}
	return h;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	Class root = fuzz_root();
	fuzz_reader rd = {data, size, 0};
	fuzz_reader *r = &rd;
	fuzz_reset_names();
	char prefix[24];
	snprintf(prefix, sizeof(prefix), "h%016llx_", (unsigned long long)fnv1a64(data, size));
	size_t plen = strlen(prefix);

	char cname[64];
	fuzz_unique_name(cname, sizeof(cname), "FuzzSelClass");
	Class cls = objc_allocateClassPair(root, cname, 0);
	objc_registerClassPair(cls);

	SEL sels[MAXSELS];
	char *names[MAXSELS];
	unsigned n = 0;
	while (!fr_empty(r) && n < MAXSELS)
	{
		char *raw = fr_str(r, 128);
		if (raw[0] == 0)
		{
			free(raw);
			continue;
		}
		size_t rlen = strlen(raw);
		char *name = malloc(plen + rlen + 1);
		memcpy(name, prefix, plen);
		memcpy(name + plen, raw, rlen + 1);
		free(raw);
		uint8_t mode = fr_u8(r);
		char *types = gen_method_types(r);
		strip_quoted_class(types);
		SEL untyped = sel_registerName(name);
		SEL typed = sel_registerTypedName_np(name, types);
		sels[n] = (mode & 1) ? typed : untyped;
		names[n] = name;
		n++;

		if (!sel_isEqual(untyped, typed) && strcmp(sel_getName(untyped), sel_getName(typed)) != 0)
		{
			/* Both must name the same selector string. */
			abort();
		}
		(void)sel_getType_np(typed);
		(void)sel_getType_np(untyped);
		if (mode & 2)
		{
			class_addMethod(cls, typed, (IMP)fuzz_imp, types);
		}
		if (mode & 4)
		{
			class_replaceMethod(cls, untyped, (IMP)fuzz_imp, types);
		}
		free(types);
	}

	for (unsigned i = 0; i < n; i++)
	{
		/* heap buffers of exactly `want` entries, so ASan sees any write past
		 * the count the caller passed */
		unsigned want = 1 + (i % 8);
		const char **tlist = malloc(want * sizeof(*tlist));
		(void)sel_copyTypes_np(names[i], tlist, want);
		free(tlist);
		(void)sel_copyTypes_np(names[i], NULL, 0);
		SEL *slist = malloc(want * sizeof(*slist));
		(void)sel_copyTypedSelectors_np(names[i], slist, want);
		free(slist);
		(void)sel_copyTypedSelectors_np(names[i], NULL, 0);
		(void)sel_getUid(names[i]);
		(void)sel_getName(sels[i]);
		(void)class_getMethodImplementation(cls, sels[i]);
		(void)class_respondsToSelector(cls, sels[i]);
		Method m = class_getInstanceMethod(cls, sels[i]);
		if (m)
		{
			(void)method_getTypeEncoding(m);
			(void)method_getTypedSelector_np(m);
		}
		if (i > 0) { (void)sel_isEqual(sels[i], sels[i - 1]); }
		free(names[i]);
	}

	objc_disposeClassPair(cls);
	return 0;
}
