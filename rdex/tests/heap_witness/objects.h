/* Task DUMP-CORPUS: the heap witness's known object set, shared between
 * heap_witness.c (which parks, walks and writes the truth) and objects.cpp
 * (which makes the C++ objects). Built only with /DRDEX_WITNESS_OBJECTS, by
 * `cargo xtask dump-corpus`; the K1 host oracle builds heap_witness.c alone.
 */
#ifndef RDEX_WITNESS_OBJECTS_H
#define RDEX_WITNESS_OBJECTS_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WITNESS_MAX_VFPTRS 4
#define WITNESS_MAX_OBJECTS 128
#define WITNESS_MAX_CHAIN 4

/* Task K2: every address and vftable word the records below keep is stored
 * xor-ed with this mask, and decoded only when truth.json is written. The
 * records are the witness's own static data, which a dump captures: kept
 * plainly, they would be a pointer to every object (so no object would be
 * unreferenced) and a vptr-like word for every vftable (a false object in
 * .data). */
#ifdef _WIN64
#define WITNESS_MASK ((ULONG_PTR)0x5a5a5a5a5a5a5a5aull)
#else
#define WITNESS_MASK ((ULONG_PTR)0x5a5a5a5aul)
#endif
#define WITNESS_ENC(x) ((ULONG_PTR)(x) ^ WITNESS_MASK)
#define WITNESS_DEC(x) ((ULONG_PTR)(x) ^ WITNESS_MASK)

/* A live object: the complete object's address, its class, where it lives,
 * and each vfptr's offset in the object with the word read there. The
 * address, the container and the vfptr words are WITNESS_ENC-encoded. */
typedef struct {
    ULONG_PTR address;
    const char *cls;
    /* heap, private_heap, stack, global; task K2: array (an element of a
     * new[] block), pool (carved from one big block), embedded (a member
     * subobject of another object) */
    const char *storage;
    ULONG_PTR size;
    int vfptrs;
    ULONG_PTR vf_offset[WITNESS_MAX_VFPTRS];
    ULONG_PTR vf_value[WITNESS_MAX_VFPTRS];
    /* Task K2. live, in_construction, in_destruction. */
    const char *state;
    /* Task K2. How a pointer to it is held: referenced (a pointer in data
     * the program keeps: a global, a heap block, a live frame), leaked
     * (nowhere), self (a global or a stack object: a root itself),
     * embedded (inside its container). */
    const char *reach;
    /* Task K2. The container: the new[] block (the cookie's address), the
     * pool block, or the embedding object; 0 for none. */
    ULONG_PTR container;
    /* Task K2. The element's index in its array, -1 otherwise. */
    int index;
    /* Task K2, fix round G3. The thread that holds it mid-lifecycle (the
     * one parked inside its constructor or destructor), 0 for a live
     * object: the comparator excuses an undecided lifecycle only when a
     * census refusal names this thread. */
    DWORD thread;
} WitnessObject;

/* A freed object: where it was, what it was, and how it was freed. The
 * address is WITNESS_ENC-encoded. */
typedef struct {
    ULONG_PTR address;
    const char *cls;
    /* heap (delete), private_heap (HeapFree); task K2: pool (destroyed in
     * place and its slot returned to the pool, the pool block still busy) */
    const char *storage;
    ULONG_PTR size;
} WitnessFreed;

/* Task K2. A new[] block: the count cookie's address, the count and the
 * stride (sizeof the element). The address is WITNESS_ENC-encoded. */
typedef struct {
    ULONG_PTR address;
    const char *cls;
    ULONG_PTR count;
    ULONG_PTR stride;
} WitnessArray;

/* A global: its name, address and size, and its class when it is an
 * object (NULL for plain data). The address is WITNESS_ENC-encoded. */
typedef struct {
    const char *name;
    ULONG_PTR address;
    ULONG_PTR size;
    const char *cls;
} WitnessGlobal;

/* A heap block holding a copy of a vptr as plain data: not an object. The
 * address and the value are WITNESS_ENC-encoded. */
typedef struct {
    ULONG_PTR address;
    ULONG_PTR value;
    const char *cls; /* whose vftable the word names */
} WitnessDecoy;

/* One vftable of one class: what a complete object of `cls` holds at
 * `offset`. Every class is recorded, the bases too, because a destructor
 * leaves its base's vftable in the object it destroys: a freed object's
 * stale vptr is usually a base's. */
typedef struct {
    const char *cls;
    ULONG_PTR offset;
    ULONG_PTR value; /* WITNESS_ENC-encoded */
    /* The destructor chain of this vfptr: the class, then each base whose
     * destructor runs on the subobject, the root last; NULL-terminated or
     * WITNESS_MAX_CHAIN long. */
    const char *const *chain;
} WitnessVftable;

extern WitnessVftable witness_vftables[WITNESS_MAX_OBJECTS];
extern int witness_vftables_count;
extern WitnessObject witness_live[WITNESS_MAX_OBJECTS];
extern int witness_live_count;
extern WitnessFreed witness_freed[WITNESS_MAX_OBJECTS];
extern int witness_freed_count;
extern WitnessGlobal witness_globals[WITNESS_MAX_OBJECTS];
extern int witness_globals_count;
extern WitnessDecoy witness_decoys[WITNESS_MAX_OBJECTS];
extern int witness_decoys_count;
extern WitnessArray witness_arrays[WITNESS_MAX_OBJECTS];
extern int witness_arrays_count;

/* Task K2 fix round G3. A class of the toolchain's, not the witness's,
 * whose vftable lies in the witness's module and whose instances the truth
 * does not enumerate: `type_info` (every RTTI type descriptor in .data is
 * one). The comparator sets reports of it apart by name instead of judging
 * them. The value is WITNESS_ENC-encoded. */
typedef struct {
    const char *cls;
    ULONG_PTR value;
} WitnessForeign;

#define WITNESS_MAX_FOREIGN 4
extern WitnessForeign witness_foreign[WITNESS_MAX_FOREIGN];
extern int witness_foreign_count;
/* The private heap the objects use, for the truth. */
extern HANDLE witness_object_heap;

/* Make the heap, private-heap and global objects, free some, start the
 * task-K2 threads (one parked inside a constructor, one inside a
 * destructor) and wait until each is parked, then make the stack objects
 * in this frame and call `park` while they are alive; return what `park`
 * returned. */
int witness_objects_park(int (*park)(void));

#ifdef __cplusplus
}
#endif

#endif
