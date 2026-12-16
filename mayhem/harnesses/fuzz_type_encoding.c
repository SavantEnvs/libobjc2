/*
 * Type-encoding parser (encoding2.c): size/alignment/skip/layout over a type
 * encoding generated from the input, plus a method signature generated from
 * the input added to a per-input class and read back with every method_*
 * signature getter.
 *
 * The encodings are generated (fuzz_common.h gen_type) because these APIs are
 * specified to take compiler-style encodings: an unknown character is a
 * deliberate abort() in sizeof_type/alignof_type, so raw bytes would only
 * exercise that.  Within the grammar every construct the parser knows is
 * produced: qualifiers, primitives, complex (j), bitfields (b), pointers,
 * arrays, structs and unions with and without field names, opaque structs,
 * blocks (@?) and quoted class names (@"Name").
 *
 * Kept across inputs: the root class and selectors.  The per-input class is
 * disposed before returning.
 */
#include "fuzz_common.h"
#include <objc/encoding.h>

static SEL fuzz_sel;

static void layout(const char *type)
{
	/* objc_layout_structure is the struct layout API (it parses up to '}') */
	if (type[0] != '{') { return; }
	struct objc_struct_layout lay;
	objc_layout_structure(type, &lay);
	unsigned n = 0;
	while (objc_layout_structure_next_member(&lay) && n++ < 64)
	{
		unsigned int offset = 0, align = 0;
		const char *mtype = NULL;
		objc_layout_structure_get_info(&lay, &offset, &align, &mtype);
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	Class root = fuzz_root();
	if (!fuzz_sel) { fuzz_sel = sel_registerName("fuzzMethod"); }
	fuzz_reader rd = {data, size, 0};
	fuzz_reader *r = &rd;
	fuzz_reset_names();

	/* a complete data type: size/alignment of void or an incomplete type is undefined */
	char *t = gen_type(r, 0);
	const char *q = objc_skip_type_qualifiers(t);
	(void)objc_sizeof_type(t);
	(void)objc_alignof_type(t);
	(void)objc_aligned_size(t);
	(void)objc_promoted_size(t);
	(void)objc_skip_typespec(t);
	(void)objc_skip_argspec(t);
	(void)objc_get_type_qualifiers(t);
	layout(q);
	free(t);

	char *mt = gen_method_types(r);
	char cname[64];
	fuzz_unique_name(cname, sizeof(cname), "FuzzEncClass");
	Class cls = objc_allocateClassPair(root, cname, 0);
	class_addMethod(cls, fuzz_sel, (IMP)fuzz_imp, mt);
	objc_registerClassPair(cls);
	Method m = class_getInstanceMethod(cls, fuzz_sel);
	if (m)
	{
		unsigned nargs = method_getNumberOfArguments(m);
		for (unsigned i = 0; i <= nargs + 1; i++)
		{
			free(method_copyArgumentType(m, i));
			char buf[8];
			method_getArgumentType(m, i, buf, sizeof(buf));
		}
		free(method_copyReturnType(m));
		char buf[8];
		method_getReturnType(m, buf, sizeof(buf));
		(void)method_getTypeEncoding(m);
		(void)method_getTypedSelector_np(m);
		(void)class_getMethodImplementation(cls, fuzz_sel);
	}
	objc_disposeClassPair(cls);
	free(mt);
	return 0;
}
