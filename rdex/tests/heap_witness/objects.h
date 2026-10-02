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
#define WITNESS_MAX_OBJECTS 64
#define WITNESS_MAX_CHAIN 4

/* A live object: the complete object's address, its class, where it lives,
 * and each vfptr's offset in the object with the word read there. */
typedef struct {
    ULONG_PTR address;
    const char *cls;
    const char *storage; /* heap, private_heap, stack, global */
    ULONG_PTR size;
    int vfptrs;
    ULONG_PTR vf_offset[WITNESS_MAX_VFPTRS];
    ULONG_PTR vf_value[WITNESS_MAX_VFPTRS];
} WitnessObject;

/* A freed object: where it was, what it was, and how it was freed. */
typedef struct {
    ULONG_PTR address;
    const char *cls;
    const char *storage; /* heap (delete), private_heap (HeapFree) */
    ULONG_PTR size;
} WitnessFreed;

/* A global: its name, address and size, and its class when it is an
 * object (NULL for plain data). */
typedef struct {
    const char *name;
    ULONG_PTR address;
    ULONG_PTR size;
    const char *cls;
} WitnessGlobal;

/* A heap block holding a copy of a vptr as plain data: not an object. */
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
    ULONG_PTR value;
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
/* The private heap the objects use, for the truth. */
extern HANDLE witness_object_heap;

/* Make the heap, private-heap and global objects, free some, then make the
 * stack objects in this frame and call `park` while they are alive; return
 * what `park` returned. */
int witness_objects_park(int (*park)(void));

#ifdef __cplusplus
}
#endif

#endif
