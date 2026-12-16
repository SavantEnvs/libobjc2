/*
 * Runtime API operation sequences: the input is a list of (op, arg) bytes that
 * create, register, extend, enumerate and dispose classes and protocols through
 * the exported runtime API (class_table.c, hash_table.h enumeration, runtime.c,
 * protocol.c, dtable.c, ivar.c).
 *
 * Kept across inputs on purpose, all read-only after the first input: the
 * root class FuzzRoot, selectors (from a bounded name set) and a pool of 16
 * registered protocols whose contents are fixed (pool_init), not taken from
 * any input, because the runtime has no API to remove a protocol.  What an
 * input builds itself goes into a per-input protocol that is never registered
 * (case 5), so it never enters the global protocol table and no later input
 * can see it.  Every class an input creates is disposed before the input
 * returns, so the class table is back to its starting state, and class names
 * restart from FuzzClass1 on every input (fuzz_reset_names).
 *
 * API contract followed: a class pair is disposed only when it has no live
 * subclasses (Apple/GNUstep docs for objc_disposeClassPair), ivars are added
 * only before registration (class_addIvar), and root classes are never
 * disposed.
 */
#include "fuzz_common.h"
#include <objc/runtime-deprecated.h>

#define NSLOTS 8

typedef struct
{
	Class cls;
	int registered;
	int parent; /* slot index, or -1 for FuzzRoot */
} slot;

static slot slots[NSLOTS];

#define NPOOL 16
static Protocol *pool[NPOOL];

/* The 16 registered protocols, built once with fixed contents: one method
 * description each (required/optional, instance/class from the index) and,
 * after the first, adoption of an earlier pool protocol, so conformance walks
 * a protocol hierarchy.  The types strings are literals: the runtime keeps
 * the pointer (protocol.c protocol_addMethodDescription). */
static void pool_init(void)
{
	if (pool[0]) { return; }
	for (unsigned i = 0; i < NPOOL; i++)
	{
		char name[32];
		snprintf(name, sizeof(name), "FuzzProto%u", i);
		Protocol *p = objc_allocateProtocol(name);
		char sname[32];
		snprintf(sname, sizeof(sname), "poolMethod%u", i % 4);
		protocol_addMethodDescription(p, sel_registerName(sname), "v16@0:8", i & 1, (i >> 1) & 1);
		if (i > 0) { protocol_addProtocol(p, pool[(i - 1) / 2]); }
		objc_registerProtocol(p);
		pool[i] = p;
	}
}

static int live_children(int idx)
{
	for (int i = 0; i < NSLOTS; i++)
	{
		if (slots[i].cls && slots[i].parent == idx) { return 1; }
	}
	return 0;
}

static void dispose_slot(int idx)
{
	slot *s = &slots[idx];
	if (!s->cls) { return; }
	for (int i = 0; i < NSLOTS; i++)
	{
		if (slots[i].cls && slots[i].parent == idx) { dispose_slot(i); }
	}
	if (!s->registered) { objc_registerClassPair(s->cls); }
	objc_disposeClassPair(s->cls);
	s->cls = Nil;
	s->registered = 0;
	s->parent = -1;
}

static SEL pick_sel(fuzz_reader *r)
{
	static const char *names[] = {"foo", "bar", "baz:", "init", "description",
	                              "setValue:forKey:", "count", "x", "y:z:"};
	char tmp[48];
	snprintf(tmp, sizeof(tmp), "%s%u", names[fr_u8(r) % 9], fr_u8(r) % 4);
	return sel_registerName(tmp);
}

static void enumerate_next_class(fuzz_reader *r)
{
	void *state = NULL;
	unsigned limit = 1 + fr_u8(r);
	unsigned n = 0;
	Class c;
	while (n < limit && (c = objc_next_class(&state)) != Nil)
	{
		(void)class_getName(c);
		n++;
	}
	/* Calling again with the same state after the end was reached is how the
	 * pre-a6b499f34a enumerator was read after free. */
	if (fr_u8(r) & 1) { (void)objc_next_class(&state); }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	Class root = fuzz_root();
	fuzz_reader rd = {data, size, 0};
	fuzz_reader *r = &rd;
	pool_init();
	fuzz_reset_names();
	/* this input's own protocol, allocated on first use, never registered */
	Protocol *scratch = NULL;
	/* the types strings scratch holds; freed at the end, when nothing can
	 * reach scratch any more (the classes that adopted it are disposed) */
	char *scratch_types[256 * 3];
	unsigned nscratch_types = 0;
	for (int i = 0; i < NSLOTS; i++)
	{
		slots[i].cls = Nil;
		slots[i].registered = 0;
		slots[i].parent = -1;
	}

	unsigned ops = 0;
	while (!fr_empty(r) && ops++ < 256)
	{
		uint8_t op = fr_u8(r) % 16;
		int idx = fr_u8(r) % NSLOTS;
		slot *s = &slots[idx];
		switch (op)
		{
			case 0: /* allocate */
			{
				if (s->cls) { break; }
				int p = fr_u8(r) % (NSLOTS + 1);
				Class super = root;
				int parent = -1;
				if (p < NSLOTS && slots[p].cls && slots[p].registered && p != idx)
				{
					super = slots[p].cls;
					parent = p;
				}
				char name[64];
				fuzz_unique_name(name, sizeof(name), "FuzzClass");
				s->cls = objc_allocateClassPair(super, name, fr_u8(r) % 64);
				s->registered = 0;
				s->parent = s->cls ? parent : -1;
				break;
			}
			case 1: /* register */
				if (s->cls && !s->registered)
				{
					objc_registerClassPair(s->cls);
					s->registered = 1;
				}
				break;
			case 2: /* dispose */
				if (s->cls && !live_children(idx)) { dispose_slot(idx); }
				break;
			case 3: /* add method */
				if (s->cls)
				{
					char *types = gen_method_types(r);
					SEL sel = pick_sel(r);
					if (fr_u8(r) & 1)
					{
						class_addMethod(s->cls, sel, (IMP)fuzz_imp, types);
					}
					else
					{
						class_replaceMethod(s->cls, sel, (IMP)fuzz_imp, types);
					}
					free(types);
				}
				break;
			case 4: /* add ivar */
				if (s->cls && !s->registered)
				{
					char ivname[16];
					snprintf(ivname, sizeof(ivname), "iv%u", fr_u8(r) % 8);
					char *types = gen_type(r, 0);
					uint8_t sz = fr_u8(r) % 33;
					uint8_t al = fr_u8(r) % 5;
					class_addIvar(s->cls, ivname, sz, al, types);
					free(types);
				}
				break;
			case 5: /* protocol: extend this input's protocol, adopt one */
			{
				/* Input-built method descriptions and adoptions go into an
				 * unregistered per-input protocol: registered protocols can
				 * never be removed, so registering input-built ones would
				 * carry state into later inputs. */
				if (!scratch) { scratch = objc_allocateProtocol("FuzzScratchProto"); }
				unsigned nm = fr_u8(r) % 4;
				for (unsigned i = 0; i < nm; i++)
				{
					char *types = gen_method_types(r);
					uint8_t f = fr_u8(r);
					/* protocol_addMethodDescription keeps the caller's types
					 * pointer (protocol.c), so it lives until the input ends */
					scratch_types[nscratch_types++] = types;
					protocol_addMethodDescription(scratch, pick_sel(r), types, f & 1, (f >> 1) & 1);
				}
				uint8_t a = fr_u8(r);
				if (a & 0x80) { protocol_addProtocol(scratch, pool[a % NPOOL]); }
				Protocol *p = (fr_u8(r) & 1) ? scratch : pool[fr_u8(r) % NPOOL];
				if (s->cls) { class_addProtocol(s->cls, p); }
				break;
			}
			case 6: /* objc_getClassList */
			{
				int want = fr_u8(r) % 32;
				Class *buf = want ? calloc(want, sizeof(Class)) : NULL;
				int total = objc_getClassList(buf, want);
				(void)total;
				free(buf);
				break;
			}
			case 7: /* objc_copyProtocolList */
			{
				unsigned n = 0;
				Protocol **l = objc_copyProtocolList(&n);
				for (unsigned i = 0; i < n && i < 4; i++) { (void)protocol_getName(l[i]); }
				free(l);
				break;
			}
			case 8:
				enumerate_next_class(r);
				break;
			case 9: /* objc_copyClassList */
			{
				unsigned n = 0;
				Class *l = objc_copyClassList(&n);
				free(l);
				break;
			}
			case 10: /* method lookup */
				if (s->cls && s->registered)
				{
					SEL sel = pick_sel(r);
					(void)class_getMethodImplementation(s->cls, sel);
					(void)class_respondsToSelector(s->cls, sel);
					(void)class_getInstanceMethod(s->cls, sel);
					(void)class_getClassMethod(s->cls, sel);
				}
				break;
			case 11: /* name lookups */
				if (s->cls)
				{
					const char *n = class_getName(s->cls);
					(void)objc_getClass(n);
					(void)objc_lookUpClass(n);
					(void)objc_getMetaClass(n);
					(void)class_getSuperclass(s->cls);
					(void)class_isMetaClass(object_getClass((id)s->cls));
				}
				break;
			case 12: /* introspection copies */
				if (s->cls)
				{
					unsigned n = 0;
					Method *m = class_copyMethodList(s->cls, &n);
					for (unsigned i = 0; i < n; i++)
					{
						(void)method_getName(m[i]);
						(void)method_getTypeEncoding(m[i]);
					}
					free(m);
					Ivar *iv = class_copyIvarList(s->cls, &n);
					for (unsigned i = 0; i < n; i++)
					{
						(void)ivar_getName(iv[i]);
						/* offsets exist once the class is registered (runtime.c
						 * keeps the raw offset in the pointer field until then) */
						if (s->registered) { (void)ivar_getOffset(iv[i]); }
						(void)ivar_getTypeEncoding(iv[i]);
					}
					free(iv);
					Protocol **pl = class_copyProtocolList(s->cls, &n);
					free(pl);
					(void)class_getInstanceSize(s->cls);
				}
				break;
			case 13: /* conformance */
				if (s->cls)
				{
					uint8_t w = fr_u8(r);
					Protocol *p;
					if ((w & 0x80) && scratch) { p = scratch; }
					else
					{
						char pname[32];
						snprintf(pname, sizeof(pname), "FuzzProto%u", w % NPOOL);
						p = objc_getProtocol(pname);
					}
					if (p)
					{
						(void)class_conformsToProtocol(s->cls, p);
						(void)protocol_conformsToProtocol(p, pool[fr_u8(r) % NPOOL]);
						unsigned n = 0;
						struct objc_method_description *d =
							protocol_copyMethodDescriptionList(p, fr_u8(r) & 1, fr_u8(r) & 1, &n);
						free(d);
						Protocol **pl = protocol_copyProtocolList(p, &n);
						free(pl);
					}
				}
				break;
			case 14: /* instance create/destroy (no methods are sent) */
				if (s->cls && s->registered)
				{
					id obj = class_createInstance(s->cls, fr_u8(r) % 32);
					if (obj)
					{
						Ivar iv = class_getInstanceVariable(s->cls, "iv0");
						(void)iv;
						object_dispose(obj);
					}
				}
				break;
			case 15: /* ivar lookup */
				if (s->cls)
				{
					char ivname[16];
					snprintf(ivname, sizeof(ivname), "iv%u", fr_u8(r) % 8);
					Ivar iv = class_getInstanceVariable(s->cls, ivname);
					if (iv && s->registered) { (void)ivar_getOffset(iv); }
				}
				break;
		}
	}

	for (int i = 0; i < NSLOTS; i++)
	{
		if (slots[i].cls && slots[i].parent == -1) { dispose_slot(i); }
	}
	for (unsigned i = 0; i < nscratch_types; i++) { free(scratch_types[i]); }
	return 0;
}
