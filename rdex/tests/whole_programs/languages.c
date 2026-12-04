/* What a language does to texts. */
#include <windows.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static unsigned seed = 1;
static unsigned next(unsigned below) {
    seed = seed * 1103515245 + 12345;
    return (seed >> 16) % below;
}

/* Texts of few letters, so that their start is often the same. */
static void orders(void) {
    static const wchar_t letters[] = L"aAbB-'- 1_+\x01z.";
    static const DWORD flags[] = {0, SORT_STRINGSORT, NORM_IGNORECASE, NORM_IGNORESYMBOLS, LINGUISTIC_IGNORECASE,
                                  NORM_IGNORECASE | SORT_STRINGSORT, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS | 1};
    char line[21] = "";
    int i, j, round;
    for (round = 0; round < 32; round++) {
        for (i = 0; i < 20; i++) {
            wchar_t pair[2][8] = {0};
            char narrow[2][8] = {0};
            for (j = 0; j < 2; j++) {
                int length = next(7), at;
                for (at = 0; at < length; at++)
                    narrow[j][at] = (char)(pair[j][at] = round & 16 ? letters[next(14)] : 1 + next(127));
            }
            switch (round & 15) {
            case 8: j = 2 + lstrcmpA(narrow[0], narrow[1]); break;
            case 9: j = 2 + lstrcmpiA(narrow[0], narrow[1]); break;
            case 10: j = 2 + lstrcmpW(pair[0], pair[1]); break;
            case 11: j = 2 + lstrcmpiW(pair[0], pair[1]); break;
            case 12: j = CompareStringA(LOCALE_INVARIANT, 0, narrow[0], -1, narrow[1], -1); break;
            case 13: j = CompareStringW(0x409, 0, pair[0], 5, pair[1], 4); break;
            default: j = CompareStringEx(L"en-US", flags[round & 7], pair[0], -1, pair[1], -1, NULL, NULL, 0);
            }
            line[i] = (char)('0' + j);
        }
        printf("%2d %s\n", round, line);
    }
}

static void facts(void) {
    int i, j, n;
    for (i = 0; i < 0x1100; i++) {
        wchar_t text[200] = L"";
        DWORD number = 0;
        /* Said in the language of the machine, or with more than letters in it. */
        if (i == 0x90) i = 0x1000;
        if (i == 2 || i == 6 || i == 0x58 || i == 0x6f || i == 0x7a || i == 0x81 || i == 0x1013) continue;
        for (j = 0; j < 2; j++) {
            const wchar_t *language = j ? L"" : L"en-US";
            n = GetLocaleInfoEx(language, i | LOCALE_NOUSEROVERRIDE, text, 200);
            if (!n) continue;
            printf("%x %d", i, n);
            for (n = 0; text[n]; n++) printf(text[n] < 127 ? "%lc" : " %x", text[n]);
            if (GetLocaleInfoEx(language, i | LOCALE_RETURN_NUMBER | LOCALE_NOUSEROVERRIDE, (wchar_t *)&number, 2))
                printf(" = %lu", number);
            printf("\n");
        }
    }
}
static void names(const wchar_t *n){ SetLastError(0); LCID id = LocaleNameToLCID(n, 0); printf("[%ls] %lx %lu valid %d\n", n, id, GetLastError(), IsValidLocaleName(n)); }
static void info(const wchar_t *n, LCTYPE t, int size){ wchar_t b[100]; b[0]=0; SetLastError(0); int r=GetLocaleInfoEx(n,t,size?b:NULL,size); printf("[%ls] %lx %d: %d %lu %.*ls\n", n?n:L"null", t,size,r,GetLastError(), r>0&&size?r:0, b);}
static void date(const wchar_t *n, DWORD f, const wchar_t *fmt, SYSTEMTIME *t, int size){ wchar_t b[200]=L""; SetLastError(0); int r=GetDateFormatEx(n,f,t,fmt,size?b:NULL,size,NULL); printf("date %lx [%ls] %d: %d %lu [%ls]\n", f, fmt?fmt:L"null",size,r,GetLastError(),r?b:L"");}
static void tim(const wchar_t *n, DWORD f, const wchar_t *fmt, SYSTEMTIME *t, int size){ wchar_t b[200]=L""; SetLastError(0); int r=GetTimeFormatEx(n,f,t,fmt,size?b:NULL,size); printf("time %lx [%ls] %d: %d %lu [%ls]\n", f, fmt?fmt:L"null",size,r,GetLastError(),r?b:L"");}
int main(void){
 wchar_t b[90]; int i;
 static const wchar_t *const n[]={L"en-US",L"en-us",L"EN-US",L"",L"english",L"C"};
 for(i=0;i<6;i++) names(n[i]);
 info(L"en-US",0x3,100);info(L"EN-us",0x3,2);info(L"en-US",0x3,0);info(L"en-US",0x9999,9);info(L"en-US",0x20000009,2);info(L"en-US",0x20000003,9);info(L"en-US",0x20000009,1);
 for(i=0;i<3;i++){ static const LCID ids[]={0x409,0x7f,0xffffffff}; SetLastError(0); int r=LCIDToLocaleName(ids[i],b,85,0); printf("%lx %d %lu %ls %d %d\n",ids[i],r,GetLastError(),r?b:L"",IsValidLocale(ids[i],1),IsValidLocale(ids[i],2));}
 SYSTEMTIME t={2024,3,0,7,9,5,8,4}, bad={2023,2,0,30,25,0,0,0};
 static const wchar_t *const f[]={NULL,L"d dd ddd dddd",L"M MM MMM MMMM",L"y yy yyy yyyy yyyyy",L"dd'th of' MMMM",L"''d''",L"gg yyyy",L"'open",L"abc d",L"dddddd MMMMMM",L"yyyy-MM-ddTHH:mm:ss",L"",L"'it''s' d",L"g",L"MMMM d d MMMM"};
 for(i=0;i<15;i++) date(L"en-US",0,f[i],&t,200);
 date(L"en-US",1,NULL,&t,200);date(L"en-US",2,NULL,&t,200);date(L"en-US",8,NULL,&t,200);date(L"en-US",0x80,NULL,&t,200);date(L"en-US",3,NULL,&t,200);date(L"en-US",1,L"d",&t,200);date(L"en-US",0,NULL,&bad,200);date(L"en-US",0,NULL,&t,3);date(L"en-US",0,NULL,&t,0);date(L"",0,NULL,&t,200);date(L"",2,NULL,&t,200);date(L"en-US",0x80000000,NULL,&t,200);
 static const wchar_t *const g[]={NULL,L"h hh hhh H HH HHH",L"m mm mmm s ss sss",L"t tt ttt",L"hh 'o''clock' tt",L"HH-mm-ss",L"dd HH",L"h:mm",L"mm:h",L"H",L"'x"};
 for(i=0;i<11;i++) tim(L"en-US",0,g[i],&t,200);
 t.wHour=0; tim(L"en-US",0,g[1],&t,200); tim(L"en-US",0,g[3],&t,200); t.wHour=12;tim(L"en-US",0,g[1],&t,200);tim(L"en-US",0,g[3],&t,200); t.wHour=15;
 for(i=0;i<16;i++) tim(L"en-US",i,NULL,&t,200);
 tim(L"en-US",1,L"h:mm:ss tt",&t,200);tim(L"en-US",2,L"h:mm:ss tt",&t,200);tim(L"en-US",2,L"ss tt h",&t,200);tim(L"en-US",4,L"h tt",&t,200);tim(L"en-US",8,L"h tt",&t,200);
 tim(L"en-US",0,NULL,&bad,200);tim(L"",0,NULL,&t,200);tim(L"en-US",0,NULL,&t,3);tim(L"en-US",0,NULL,&t,0);
 printf("%d\n", CompareStringW(0x409,0,L"a",-2,L"b",1)); 
 orders();
 facts();
 { struct tm when = {8, 5, 15, 7, 2, 124, 4, 66, 0}; char text[200]; const char *got;
   got = setlocale(LC_ALL, "en-US"); printf("%s\n", got ? got : "none");
   strftime(text, 200, "%A %a %B %b %c %x %X %p %%", &when); printf("%s\n", text);
   printf("%d %s\n", strcoll("a", "B"), localeconv()->currency_symbol);
   got = setlocale(LC_ALL, "English_United States.1252"); printf("%s\n", got ? got : "none");
   got = setlocale(LC_ALL, "nonsense"); printf("%s\n", got ? got : "none"); }
 return 0;}

