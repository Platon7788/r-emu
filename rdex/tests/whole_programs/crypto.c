/* Hashes and ciphers of Windows. */
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "advapi32")
#pragma comment(lib, "bcrypt")

static void hex(const BYTE *data, DWORD size) {
    DWORD i;
    for (i = 0; i < size; i++) printf("%02x", data[i]);
    printf("\n");
}

static void say(const char *what, BOOL result) {
    printf("%s %d", what, result);
    if (!result) printf(" error %lx", GetLastError());
    printf("\n");
    SetLastError(0);
}

static void hashes(HCRYPTPROV provider) {
    static const ALG_ID kinds[] = {CALG_MD5, CALG_SHA1, CALG_SHA_256, CALG_SHA_384, CALG_SHA_512, CALG_AES_128, 0x1234};
    HCRYPTHASH hash;
    BYTE data[64];
    DWORD size, value;
    int i;
    for (i = 0; i < 7; i++) {
        hash = 0;
        say("hash", CryptCreateHash(provider, kinds[i], 0, 0, &hash));
        if (!hash) continue;
        CryptHashData(hash, (BYTE *)"some ", 5, 0);
        CryptHashData(hash, (BYTE *)"text", 4, 0);
        size = 4;
        say("size", CryptGetHashParam(hash, HP_HASHSIZE, (BYTE *)&value, &size, 0));
        printf("%lu\n", value);
        size = 4;
        say("kind", CryptGetHashParam(hash, HP_ALGID, (BYTE *)&value, &size, 0));
        printf("%lx\n", value);
        size = 3;
        say("small", CryptGetHashParam(hash, HP_HASHVAL, data, &size, 0));
        printf("%lu\n", size);
        size = sizeof data;
        say("value", CryptGetHashParam(hash, HP_HASHVAL, data, &size, 0));
        hex(data, size);
        say("late", CryptHashData(hash, (BYTE *)"x", 1, 0));
        say("destroy", CryptDestroyHash(hash));
    }
}

static void key_facts(HCRYPTKEY key) {
    static const DWORD what[] = {KP_KEYLEN, KP_BLOCKLEN, KP_MODE, KP_PADDING, KP_ALGID};
    int i;
    for (i = 0; i < 5; i++) {
        DWORD value = 77, size = 4;
        BOOL result = CryptGetKeyParam(key, what[i], (BYTE *)&value, &size, 0);
        printf(" %d:%lu", result, value);
    }
    printf("\n");
}

static void cipher(HCRYPTPROV provider, ALG_ID kind, DWORD flags) {
    HCRYPTHASH hash;
    HCRYPTKEY key = 0;
    BYTE data[64] = "a text that is longer than a block", iv[16] = "initial vector!";
    DWORD size = 34, mode = CRYPT_MODE_ECB, half;
    printf("cipher %x %lx\n", kind, flags);
    CryptCreateHash(provider, CALG_SHA1, 0, 0, &hash);
    CryptHashData(hash, (BYTE *)"password", 8, 0);
    say("derive", CryptDeriveKey(provider, kind, hash, flags, &key));
    if (!key) return;
    key_facts(key);
    say("room", CryptEncrypt(key, 0, TRUE, 0, NULL, &size, 64));
    printf("%lu\n", size);
    size = 34;
    say("encrypt", CryptEncrypt(key, 0, TRUE, 0, data, &size, 64));
    printf("%lu ", size);
    hex(data, size);
    say("decrypt", CryptDecrypt(key, 0, TRUE, 0, data, &size));
    printf("%lu %.*s\n", size, (int)size, data);
    say("vector", CryptSetKeyParam(key, KP_IV, iv, 0));
    size = 34;
    say("encrypt", CryptEncrypt(key, 0, TRUE, 0, data, &size, 64));
    hex(data, size);
    /* In two parts. */
    half = 16;
    say("decrypt", CryptDecrypt(key, 0, FALSE, 0, data, &half));
    half = size - 16;
    say("decrypt", CryptDecrypt(key, 0, TRUE, 0, data + 16, &half));
    printf("%lu %.34s\n", half, data);
    say("mode", CryptSetKeyParam(key, KP_MODE, (BYTE *)&mode, 0));
    size = 34;
    say("encrypt", CryptEncrypt(key, 0, TRUE, 0, data, &size, 64));
    hex(data, size);
    data[size - 1] ^= 1;
    say("wrong", CryptDecrypt(key, 0, TRUE, 0, data, &size));
    size = 34;
    say("small", CryptEncrypt(key, 0, TRUE, 0, data, &size, 35));
    printf("%lu\n", size);
    CryptDestroyKey(key);
    CryptDestroyHash(hash);
}

static void import(HCRYPTPROV provider, ALG_ID kind, DWORD length) {
    struct {
        BLOBHEADER head;
        DWORD size;
        BYTE key[32];
    } blob = {{PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, 0}, 0, "0123456789abcdef0123456789abcde"};
    BYTE data[32] = "sixteen letters!", out[64];
    DWORD size = 16;
    HCRYPTKEY key = 0;
    blob.head.aiKeyAlg = kind;
    blob.size = length;
    printf("import %x\n", kind);
    say("import", CryptImportKey(provider, (BYTE *)&blob, 12 + length, 0, CRYPT_EXPORTABLE, &key));
    if (!key) return;
    key_facts(key);
    say("encrypt", CryptEncrypt(key, 0, FALSE, 0, data, &size, 32));
    hex(data, size);
    size = sizeof out;
    say("export", CryptExportKey(key, 0, PLAINTEXTKEYBLOB, 0, out, &size));
    hex(out, size);
    say("destroy", CryptDestroyKey(key));
}

/* A hash with a key: the usual way is a key of a cipher that takes any length. */
static void keyed(HCRYPTPROV provider) {
    struct {
        BLOBHEADER head;
        DWORD size;
        BYTE key[6];
    } blob = {{PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_RC2}, 6, "secre"};
    HMAC_INFO info = {CALG_SHA_256};
    HCRYPTKEY key = 0;
    HCRYPTHASH hash = 0;
    BYTE out[64];
    DWORD size = sizeof out, kind = 0, four = 4;
    say("import", CryptImportKey(provider, (BYTE *)&blob, 18, 0, CRYPT_IPSEC_HMAC_KEY, &key));
    say("hash", CryptCreateHash(provider, CALG_HMAC, key, 0, &hash));
    say("early", CryptHashData(hash, (BYTE *)"text", 4, 0));
    say("which", CryptSetHashParam(hash, HP_HMAC_INFO, (BYTE *)&info, 0));
    say("data", CryptHashData(hash, (BYTE *)"text", 4, 0));
    say("value", CryptGetHashParam(hash, HP_HASHVAL, out, &size, 0));
    hex(out, size);
    say("kind", CryptGetHashParam(hash, HP_ALGID, (BYTE *)&kind, &four, 0));
    printf("%lx\n", kind);
    CryptDestroyHash(hash);
    CryptDestroyKey(key);
}

static void newer(void) {
    static const WCHAR *const hashes[] = {L"MD5", L"SHA1", L"SHA256", L"SHA512"};
    BYTE key[32] = "0123456789abcdef0123456789abcde", iv[16] = "initial vector!", data[64] = "a text that is longer than a block";
    BYTE out[64], object[1024];
    BCRYPT_ALG_HANDLE algorithm;
    BCRYPT_HASH_HANDLE hash;
    BCRYPT_KEY_HANDLE handle;
    DWORD size, value;
    int i, j;
    for (i = 0; i < 8; i++) {
        printf("%lx ", BCryptOpenAlgorithmProvider(&algorithm, hashes[i / 2], NULL, i & 1 ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0));
        printf("%lx ", BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH, (BYTE *)&value, 4, &size, 0));
        printf("%lu ", value);
        printf("%lx ", BCryptCreateHash(algorithm, &hash, i & 1 ? object : NULL, i & 1 ? 1024 : 0, i & 1 ? key : NULL, i & 1 ? 5 : 0, 0));
        printf("%lx ", BCryptHashData(hash, data, 34, 0));
        printf("%lx ", BCryptFinishHash(hash, out, value, 0));
        hex(out, value);
        printf("%lx ", BCryptDestroyHash(hash));
        printf("%lx\n", BCryptCloseAlgorithmProvider(algorithm, 0));
    }
    printf("%lx\n", BCryptOpenAlgorithmProvider(&algorithm, L"nothing", NULL, 0));
    for (i = 0; i < 4; i++) {
        BCryptOpenAlgorithmProvider(&algorithm, i == 3 ? L"RC4" : L"AES", NULL, 0);
        if (i == 1)
            printf("%lx ", BCryptSetProperty(algorithm, BCRYPT_CHAINING_MODE, (BYTE *)BCRYPT_CHAIN_MODE_ECB,
                                             sizeof BCRYPT_CHAIN_MODE_ECB, 0));
        BCryptGetProperty(algorithm, BCRYPT_BLOCK_LENGTH, (BYTE *)&value, 4, &size, 0);
        printf("%lu ", value);
        printf("%lx ", BCryptGenerateSymmetricKey(algorithm, &handle, NULL, 0, key, i == 2 ? 32 : 16, 0));
        for (j = 0; j < 16; j++) iv[j] = (BYTE)j;
        printf("%lx ", BCryptEncrypt(handle, data, 34, NULL, i == 1 || i == 3 ? NULL : iv, i == 1 || i == 3 ? 0 : 16, NULL, 0, &size,
                                     i == 3 ? 0 : BCRYPT_BLOCK_PADDING));
        printf("%lu ", size);
        printf("%lx ", BCryptEncrypt(handle, data, 34, NULL, i == 1 || i == 3 ? NULL : iv, i == 1 || i == 3 ? 0 : 16, out, 64, &size,
                                     i == 3 ? 0 : BCRYPT_BLOCK_PADDING));
        hex(out, size);
        if (i != 3) {
            for (j = 0; j < 16; j++) iv[j] = (BYTE)j;
            printf("%lx ", BCryptDecrypt(handle, out, size, NULL, i == 1 ? NULL : iv, i == 1 ? 0 : 16, out, 64, &size, BCRYPT_BLOCK_PADDING));
            printf("%lu %.*s\n", size, (int)size, out);
        }
        printf("%lx\n", BCryptEncrypt(handle, data, 5, NULL, NULL, 0, out, 64, &size, 0));
        BCryptDestroyKey(handle);
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
}

int main(void) {
    static const ALG_ID ciphers[] = {CALG_RC4, CALG_AES_128, CALG_AES_192, CALG_AES_256, CALG_DES, CALG_3DES};
    HCRYPTPROV provider = 0;
    int i;
    say("none", CryptAcquireContextA(&provider, "no such container", NULL, PROV_RSA_AES, 0));
    say("open", CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    hashes(provider);
    for (i = 0; i < 6; i++) cipher(provider, ciphers[i], 0);
    cipher(provider, CALG_RC4, 128 << 16);
    import(provider, CALG_AES_128, 16);
    import(provider, CALG_AES_256, 32);
    import(provider, CALG_RC4, 16);
    import(provider, CALG_DES, 8);
    import(provider, CALG_AES_128, 8);
    keyed(provider);
    say("close", CryptReleaseContext(provider, 0));
    say("old", CryptAcquireContextW(&provider, NULL, L"Microsoft Enhanced Cryptographic Provider v1.0", PROV_RSA_FULL,
                                    CRYPT_VERIFYCONTEXT));
    cipher(provider, CALG_RC4, 0);
    cipher(provider, CALG_AES_128, 0);
    say("close", CryptReleaseContext(provider, 0));
    newer();
    return 0;
}
