/* The same undecorated public names on the two Windows ABIs. */
#if defined(_M_IX86)
#pragma comment(linker, "/export:crc_byte=_crc_byte")
#pragma comment(linker, "/export:crc_word=_crc_word")
#define EXPORTED
#else
#define EXPORTED __declspec(dllexport)
#endif
/* Standalone unsigned arithmetic; no CRT, imports, pointers or host I/O. */
EXPORTED unsigned __cdecl crc_byte(unsigned crc, unsigned byte) {
    crc ^= byte & 255u;
    for (unsigned bit = 0; bit < 8; ++bit)
        crc = (crc >> 1) ^ ((0u - (crc & 1u)) & 0x82f63b78u);
    return crc;
}
EXPORTED unsigned __cdecl crc_word(unsigned crc, unsigned word) {
    for (unsigned i = 0; i < 4; ++i) {
        crc = crc_byte(crc, word);
        word >>= 8;
    }
    return crc;
}
