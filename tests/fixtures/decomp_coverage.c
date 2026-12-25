#define API __declspec(dllexport) __declspec(noinline)
typedef unsigned char u8;
typedef unsigned int u32;
API int read_tag(u8 *p) { return *(int *)(p+8) + p[1]; }
API int read_short(u8 *p) { return *(short *)(p+8); }
API void write_tag(u8 *p, int value) { *(int *)(p+8)=value; }
__declspec(dllexport) u8 scratch[8192]={1};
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
