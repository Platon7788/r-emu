/* rdex C fixture: a `switch` of each jump-table shape MSVC emits, compiled
 * AT TEST TIME by the host's cl.exe (x64 and x86, /Od and /O2) — see
 * ../mod.rs and audit decision D2.
 *
 * The shapes, and what /O2 makes of each (measured with the VS default
 * toolset, 14.51 on the reference host). /Od emits the same tables — not a
 * compare chain, as this comment used to say: at /Od the bound is compared
 * on the stack slot the index is then reloaded from (wave 6 task 6b,
 * measured; corrected in its fix round 1). The fixture is still built both
 * ways, and the cache key carries the flags:
 *
 *   dense_small      0..7 contiguous          → one RVA-relative jump table
 *   dense_offset     1000..1015 contiguous    → sub, then a jump table
 *   sparse_binary    powers of two            → a byte index table over
 *                                               1..32, then a jump table
 *                                               (not a compare tree)
 *   byte_indexed     0..63 with gaps           → a byte index table + jump table
 *   negative_range   -8..7                    → add, then a jump table
 *   nested_switches  a switch inside a case   → two tables in one function
 *   char_cases       'a'..'z' subset          → byte index table
 *
 * Every arm goes through a volatile sink with a distinct constant so the
 * optimiser can neither fold arms together nor turn the switch into
 * arithmetic.
 */

#define EXPORT __declspec(dllexport)

static volatile int sink;

#define ARM(n) do { sink = (n) * 7919 + 13; return sink; } while (0)

EXPORT int sw_dense_small(int x) {
    switch (x) {
    case 0: ARM(0);
    case 1: ARM(1);
    case 2: ARM(2);
    case 3: ARM(3);
    case 4: ARM(4);
    case 5: ARM(5);
    case 6: ARM(6);
    case 7: ARM(7);
    default: ARM(-1);
    }
}

EXPORT int sw_dense_offset(int x) {
    switch (x) {
    case 1000: ARM(10);
    case 1001: ARM(11);
    case 1002: ARM(12);
    case 1003: ARM(13);
    case 1004: ARM(14);
    case 1005: ARM(15);
    case 1006: ARM(16);
    case 1007: ARM(17);
    case 1008: ARM(18);
    case 1009: ARM(19);
    case 1010: ARM(20);
    case 1011: ARM(21);
    case 1012: ARM(22);
    case 1013: ARM(23);
    case 1014: ARM(24);
    case 1015: ARM(25);
    default: ARM(-2);
    }
}

EXPORT int sw_sparse_binary(int x) {
    switch (x) {
    case 1: ARM(30);
    case 2: ARM(31);
    case 4: ARM(32);
    case 8: ARM(33);
    case 16: ARM(34);
    case 32: ARM(35);
    case 64: ARM(36);
    case 128: ARM(37);
    case 256: ARM(38);
    case 512: ARM(39);
    case 1024: ARM(40);
    case 2048: ARM(41);
    default: ARM(-3);
    }
}

EXPORT int sw_byte_indexed(int x) {
    switch (x) {
    case 0: ARM(50);
    case 3: ARM(51);
    case 7: ARM(52);
    case 12: ARM(53);
    case 13: ARM(54);
    case 14: ARM(55);
    case 20: ARM(56);
    case 21: ARM(57);
    case 30: ARM(58);
    case 31: ARM(59);
    case 32: ARM(60);
    case 40: ARM(61);
    case 41: ARM(62);
    case 50: ARM(63);
    case 60: ARM(64);
    case 63: ARM(65);
    default: ARM(-4);
    }
}

EXPORT int sw_negative_range(int x) {
    switch (x) {
    case -8: ARM(70);
    case -7: ARM(71);
    case -6: ARM(72);
    case -5: ARM(73);
    case -4: ARM(74);
    case -3: ARM(75);
    case -2: ARM(76);
    case -1: ARM(77);
    case 0: ARM(78);
    case 1: ARM(79);
    case 2: ARM(80);
    case 3: ARM(81);
    case 4: ARM(82);
    case 5: ARM(83);
    case 6: ARM(84);
    case 7: ARM(85);
    default: ARM(-5);
    }
}

EXPORT int sw_nested(int x, int y) {
    switch (x) {
    case 0:
        switch (y) {
        case 0: ARM(90);
        case 1: ARM(91);
        case 2: ARM(92);
        case 3: ARM(93);
        case 4: ARM(94);
        case 5: ARM(95);
        default: ARM(-6);
        }
    case 1: ARM(96);
    case 2: ARM(97);
    case 3: ARM(98);
    case 4: ARM(99);
    case 5: ARM(100);
    case 6: ARM(101);
    case 7: ARM(102);
    default: ARM(-7);
    }
}

EXPORT int sw_char_cases(char c) {
    switch (c) {
    case 'a': ARM(110);
    case 'b': ARM(111);
    case 'c': ARM(112);
    case 'e': ARM(113);
    case 'i': ARM(114);
    case 'o': ARM(115);
    case 'u': ARM(116);
    case 'x': ARM(117);
    case 'y': ARM(118);
    case 'z': ARM(119);
    default: ARM(-8);
    }
}

int __stdcall DllMain(void* instance, unsigned long reason, void* reserved) {
    (void)instance;
    (void)reason;
    (void)reserved;
    return 1;
}
