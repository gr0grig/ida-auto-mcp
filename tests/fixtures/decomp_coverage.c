#define API __declspec(dllexport) __declspec(noinline)
typedef unsigned char u8;
typedef unsigned int u32;
API int read_tag(u8 *p) { return *(int *)(p+8) + p[1]; }
API int read_short(u8 *p) { return *(short *)(p+8); }
API void write_tag(u8 *p, int value) { *(int *)(p+8)=value; }
__declspec(dllexport) u8 scratch[8192]={1};
__declspec(dllexport) u8 *record_ptr = scratch;
API void increment_global(void) { ++record_ptr[5]; }
API void increment_arg(u8 *p) { ++p[5]; }
#if defined(_M_IX86)
__declspec(dllexport) __declspec(naked) int padded(int n) {
    __asm {
        mov eax,[esp+4]
        jmp skip
        int 3
        int 3
        int 3
skip:
        inc eax
        ret
    }
}
#endif


#if defined(_M_IX86)
#define NAKED __declspec(dllexport) __declspec(naked) int __cdecl
NAKED cc_constant(int k) {
    __asm {
        mov eax,0CCCCCCCCh
        add eax,[esp+4]
        ret
    }
}
NAKED data_base(int k) {
    __asm {
        mov eax, 10000000h
        mov edx,[esp+4]
        mov eax,[eax+edx*4+100008h]
        ret
    }
}
NAKED branch_base(int k) {
    __asm {
        mov eax, 10000000h
        mov edx,[esp+4]
        test edx,edx
        jz lookup
        and edx,3
lookup:
        mov eax,[eax+edx*4+1000h]
        ret
    }
}
NAKED stale_base(int k) {
    __asm {
        mov eax, 10000000h
        mov edx,[esp+4]
        test edx,edx
        jz lookup
        mov eax,edx
lookup:
        mov eax,[eax+1000h]
        ret
    }
}
NAKED two_kills(void) {
    __asm {
        test ecx,ecx
        jz other
        mov edx,2
        jmp use
other:
        mov edx,7
use:
        mov eax,edx
        ret
    }
}
NAKED sometimes_read(void) {
    __asm {
        test ecx,ecx
        jz other
        mov edx,3
other:
        mov eax,edx
        ret
    }
}
#endif


API int lexer(int rule, int dynamic) {
    switch (rule) {
        case 1:return 700;
        case 2:return dynamic;
        case 3:case 4:return 801;
        case 5:return 899;
        case 6:return 912;
        default:return -1;
    }
}
