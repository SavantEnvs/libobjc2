/*
 * Known-answer checks of the runtime APIs the fuzz targets drive. Prints one
 * line per check; mayhem/test.sh diffs the output against
 * mayhem/oracle_selftest.expected (x86-64 values).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <objc/runtime.h>
#include <objc/encoding.h>
#include <objc/runtime-deprecated.h>

static id imp(id self, SEL _cmd) { (void)_cmd; return self; }

int main(void)
{
	const char *types[] = {"c", "i", "q", "d", "D", "@", "^v", "{P=id}", "(U=cq)", "[4s]",
	                       "{S=\"a\"c\"b\"{T=sq}}", "{?=b0I3b3I5}", "jf", "r*"};
	for (unsigned i = 0; i < sizeof(types) / sizeof(*types); i++)
	{
		printf("type %s size=%zu align=%zu skip=%zu\n", types[i], objc_sizeof_type(types[i]),
		       objc_alignof_type(types[i]), (size_t)(objc_skip_typespec(types[i]) - types[i]));
	}

	struct objc_struct_layout lay;
	objc_layout_structure("{L=cid}", &lay);
	while (objc_layout_structure_next_member(&lay))
	{
		unsigned off, al;
		const char *t;
		objc_layout_structure_get_info(&lay, &off, &al, &t);
		printf("layout off=%u align=%u type=%c\n", off, al, *t);
	}

	SEL a = sel_registerName("oracle:with:");
	SEL b = sel_registerTypedName_np("oracle:with:", "v32@0:8i16d24");
	printf("sel name=%s equal=%d type=%s\n", sel_getName(b), sel_isEqual(a, b), sel_getType_np(b));
	const char *tl[4];
	printf("sel types=%u\n", sel_copyTypes_np("oracle:with:", tl, 4));

	Class root = objc_allocateClassPair(Nil, "OracleRoot", 0);
	objc_registerClassPair(root);
	Class c = objc_allocateClassPair(root, "OracleClass", 0);
	printf("ivar=%d\n", class_addIvar(c, "x", sizeof(int), 2, "i"));
	printf("method=%d\n", class_addMethod(c, b, (IMP)imp, "v32@0:8i16d24"));
	objc_property_attribute_t attrs[] = {{"T", "i"}, {"N", ""}, {"V", "x"}};
	printf("property=%d\n", class_addProperty(c, "x", attrs, 3));
	objc_registerClassPair(c);
	printf("lookup=%d super=%s\n", objc_getClass("OracleClass") == c, class_getName(class_getSuperclass(c)));
	Method m = class_getInstanceMethod(c, b);
	char *rt = method_copyReturnType(m), *at = method_copyArgumentType(m, 3);
	printf("method args=%u ret=%s arg3=%s responds=%d\n", method_getNumberOfArguments(m), rt, at,
	       class_respondsToSelector(c, b));
	free(rt);
	free(at);
	objc_property_t p = class_getProperty(c, "x");
	char *v = property_copyAttributeValue(p, "V");
	unsigned n = 0;
	objc_property_attribute_t *l = property_copyAttributeList(p, &n);
	printf("property attrs=%s V=%s count=%u\n", property_getAttributes(p), v, n);
	for (unsigned i = 0; i < n; i++) { printf("  %s=%s\n", l[i].name, l[i].value); }
	free(v);
	free(l);

	Protocol *pr = objc_allocateProtocol("OracleProto");
	protocol_addProperty(pr, "y", attrs, 2, YES, YES);
	objc_registerProtocol(pr);
	objc_property_t *pl = protocol_copyPropertyList2(pr, &n, YES, YES);
	printf("protocol props=%u name=%s\n", n, n ? property_getName(pl[0]) : "-");
	free(pl);
	printf("conforms=%d\n", class_addProtocol(c, pr) && class_conformsToProtocol(c, pr));

	unsigned found = 0;
	void *state = NULL;
	Class k;
	while ((k = objc_next_class(&state)) != Nil)
	{
		if (k == c || k == root) { found++; }
	}
	printf("enumerated=%u\n", found);
	objc_disposeClassPair(c);
	printf("disposed=%d\n", objc_lookUpClass("OracleClass") == Nil);
	return 0;
}
