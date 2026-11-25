/* Fixed, arithmetic-only i686 fixture. Publish undecorated aliases for
 * the x86 symbols; changing the convention changes the callee's own ret. */
#pragma comment(linker, "/export:cdecl_score=_cdecl_score")
#pragma comment(linker, "/export:stdcall_score=_stdcall_score@12")

unsigned __cdecl cdecl_score(unsigned a, unsigned b, unsigned c) {
    return 3 * a + 5 * b + 7 * c;
}
unsigned __stdcall stdcall_score(unsigned a, unsigned b, unsigned c) {
    return 11 * a + 13 * b + 17 * c;
}
