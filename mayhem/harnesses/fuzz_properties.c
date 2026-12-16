/*
 * Properties: attribute lists built from the input are added to a per-input
 * class and a per-input, never-registered protocol (class_addProperty, class_replaceProperty,
 * protocol_addProperty), which encode them into an attribute string
 * (properties.mm encodingFromAttrs), and then read back and re-parsed by every
 * getter (property_getAttributes, property_copyAttributeList,
 * property_copyAttributeValue, class_copyPropertyList, protocol_copyPropertyList2).
 *
 * Attribute names come from the documented set (T R & C W D N G S V); the
 * flag attributes (R & C W D N) carry the documented empty value, while the
 * values of T (type), G (getter), S (setter) and V (ivar) are input strings.
 * A repeated attribute name is skipped, so each name appears at most once in a
 * list.  The runtime documents fewer than 12 attributes per property
 * (properties.mm asserts it); with one of each the list stays <= 10.
 *
 * Kept across inputs on purpose: selectors registered for getters/setters
 * (the runtime cannot unregister them; they only add entries to the selector
 * table, which nothing here enumerates) and the root class.  The per-input
 * class is disposed before returning, so its name is reused by the next input.
 * The protocol is never registered: protocol_addProperty, protocol_getProperty
 * and protocol_copyPropertyList2 all work on an allocated protocol, and an
 * unregistered one never enters the global protocol table, so no input can see
 * another's protocol.  (The runtime has no API to free it; like the class's
 * property lists, which objc_disposeClassPair does not free either, it leaks.)
 */
#include "fuzz_common.h"

#define MAXPROPS 6
#define MAXATTRS 10

static const char attr_names[] = "TR&CWDNGSV";

static int fill_attrs(fuzz_reader *r, objc_property_attribute_t *attrs, char **owned, unsigned *nowned)
{
	uint8_t n = fr_u8(r) % (MAXATTRS + 1);
	int count = 0;
	for (uint8_t i = 0; i < n && !fr_empty(r); i++)
	{
		static const char *const name_strs[] = {"T", "R", "&", "C", "W", "D", "N", "G", "S", "V"};
		unsigned which = fr_u8(r) % (sizeof(attr_names) - 1);
		char c = attr_names[which];
		/* each name at most once keeps the documented count bound */
		int dup = 0;
		for (int j = 0; j < count; j++)
		{
			if (attrs[j].name[0] == c) { dup = 1; }
		}
		if (dup) { continue; }
		attrs[count].name = name_strs[which];
		switch (c)
		{
			case 'T':
			{
				char *v = (fr_u8(r) & 1) ? gen_type(r, 0) : fr_str(r, 64);
				owned[(*nowned)++] = v;
				attrs[count].value = v;
				break;
			}
			case 'G':
			case 'S':
			case 'V':
			{
				char *v = fr_str(r, 64);
				owned[(*nowned)++] = v;
				attrs[count].value = v;
				break;
			}
			default:
				attrs[count].value = "";
				break;
		}
		count++;
	}
	return count;
}

static void inspect(objc_property_t p)
{
	if (!p) { return; }
	(void)property_getName(p);
	(void)property_getAttributes(p);
	unsigned n = 0;
	objc_property_attribute_t *l = property_copyAttributeList(p, &n);
	for (unsigned i = 0; i < n; i++)
	{
		char *v = property_copyAttributeValue(p, l[i].name);
		free(v);
	}
	free(l);
	for (const char *a = attr_names; *a; a++)
	{
		char key[2] = {*a, 0};
		free(property_copyAttributeValue(p, key));
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	Class root = fuzz_root();
	fuzz_reader rd = {data, size, 0};
	fuzz_reader *r = &rd;
	fuzz_reset_names();

	char cname[64];
	fuzz_unique_name(cname, sizeof(cname), "FuzzPropClass");
	Class cls = objc_allocateClassPair(root, cname, 0);
	/* never registered, so the same name is free on every input */
	Protocol *proto = objc_allocateProtocol("FuzzPropProto");

	char *pnames[MAXPROPS];
	unsigned np = 0;
	char *owned[MAXPROPS * 2 * MAXATTRS];
	unsigned nowned = 0;

	while (!fr_empty(r) && np < MAXPROPS)
	{
		char *name = fr_str(r, 64);
		if (name[0] == 0)
		{
			/* property names are identifiers; a leading NUL is the runtime's
			 * internal marker for a compiler-swapped name (property_getName) */
			free(name);
			continue;
		}
		pnames[np++] = name;
		uint8_t mode = fr_u8(r);
		objc_property_attribute_t attrs[MAXATTRS];
		int count = fill_attrs(r, attrs, owned, &nowned);
		if (mode & 1) { class_addProperty(cls, name, attrs, count); }
		if (mode & 2)
		{
			objc_property_attribute_t attrs2[MAXATTRS];
			int count2 = fill_attrs(r, attrs2, owned, &nowned);
			class_replaceProperty(cls, name, attrs2, count2);
		}
		if (mode & 4)
		{
			protocol_addProperty(proto, name, attrs, count, (mode >> 3) & 1, (mode >> 4) & 1);
		}
	}

	objc_registerClassPair(cls);

	for (unsigned i = 0; i < np; i++)
	{
		inspect(class_getProperty(cls, pnames[i]));
		for (int req = 0; req < 2; req++)
		{
			for (int inst = 0; inst < 2; inst++)
			{
				inspect(protocol_getProperty(proto, pnames[i], req, inst));
			}
		}
	}

	unsigned n = 0;
	objc_property_t *pl = class_copyPropertyList(cls, &n);
	for (unsigned i = 0; i < n; i++) { inspect(pl[i]); }
	free(pl);
	for (int req = 0; req < 2; req++)
	{
		for (int inst = 0; inst < 2; inst++)
		{
			pl = protocol_copyPropertyList2(proto, &n, req, inst);
			for (unsigned i = 0; i < n; i++) { inspect(pl[i]); }
			free(pl);
		}
	}
	pl = protocol_copyPropertyList(proto, &n);
	free(pl);

	objc_disposeClassPair(cls);
	for (unsigned i = 0; i < np; i++) { free(pnames[i]); }
	for (unsigned i = 0; i < nowned; i++) { free(owned[i]); }
	return 0;
}
