// The C runtime's files, whose every step rests on the file APIs.
#include <direct.h>
#include <errno.h>
#include <io.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static void show(const char *path) {
    char line[64];
    FILE *file = fopen(path, "r");
    if (!file) {
        printf("%s: errno %d\n", path, errno);
        return;
    }
    while (fgets(line, sizeof line, file))
        printf("%s: %s", path, line);
    fclose(file);
}

static void did(const char *what, int result) {
    printf("%s %d", what, result);
    if (result)
        printf(" errno %d", errno);
    printf("\n");
}

int main(void) {
    char text[16] = {0};
    struct _stat info;
    struct _finddata_t found;
    intptr_t search;
    int n;
    FILE *file = fopen("notes.txt", "w+");
    for (n = 0; n < 900; n++)
        fprintf(file, "line %d\n", n);
    printf("at %ld\n", ftell(file));
    fseek(file, 14, SEEK_SET);
    printf("read %d", (int)fread(text, 1, 8, file));
    printf(" [%s] at %ld\n", text, ftell(file));
    fseek(file, -10, SEEK_END);
    fputs("the end\n", file);
    fclose(file);

    file = fopen("notes.txt", "rb");
    fseek(file, -20, SEEK_END);
    n = (int)fread(text, 1, 15, file);
    text[n] = 0;
    for (n = 0; text[n]; n++)
        printf("%02x ", text[n]);
    printf("eof %d\n", feof(file));
    fclose(file);

    file = fopen("notes.txt", "a");
    fputs("more\n", file);
    fclose(file);
    did("stat", _stat("notes.txt", &info));
    printf("size %ld mode %o\n", info.st_size, info.st_mode);

    did("mkdir", _mkdir("sub"));
    did("mkdir", _mkdir("sub"));
    did("rename", rename("notes.txt", "sub\\a.txt"));
    show("notes.txt");
    file = fopen("sub/b.txt", "w");
    fputs("one\ntwo\n", file);
    fclose(file);
    show("sub/b.txt");
    search = _findfirst("sub\\*.txt", &found);
    do
        printf("found %s %ld %x\n", found.name, (long)found.size, found.attrib & ~0x2000);
    while (_findnext(search, &found) == 0);
    _findclose(search);
    did("access", _access("sub\\a.txt", 6));
    did("access", _access("none", 0));
    did("chmod", _chmod("sub\\a.txt", _S_IREAD));
    did("remove", remove("sub\\a.txt"));
    did("chmod", _chmod("sub\\a.txt", _S_IREAD | _S_IWRITE));
    did("rmdir", _rmdir("sub"));
    did("remove", remove("sub\\a.txt"));
    did("remove", remove("sub\\b.txt"));
    did("chdir", _chdir("sub"));
    did("chdir", _chdir(".."));
    did("rmdir", _rmdir("sub"));

    file = tmpfile();
    fputs("temporary", file);
    rewind(file);
    printf("tmpfile %s\n", fgets(text, sizeof text, file));
    fclose(file);
    return 0;
}
