#define API __declspec(dllexport) __declspec(noinline)
typedef struct Record { int count; int limit; } Record;
API int limit_value(Record *p) { return p->limit + 1; }
API int reader(Record *p) {
    int result = limit_value(p);
    p->count = result;
    return result + 2;
}
API int writer(Record *p, int value) { p->count = value; return p->limit; }
API int flip(int k) { return k == 65 ? 700 : 933; }
API int indexed(int *arr, int n) {
    int sum = 0;
    for (int i = 0; i < n; ++i) sum += arr[i];
    return sum;
}


__declspec(dllexport) unsigned char order[] = {0, 1, 2, 1, 2, 0, 1, 2, 1, 2};
API int dispatch_id(int k, int v) {
    switch (k) {
    case 0: case 5: return v * 20;
    case 1: case 3: case 6: case 8: return v ^ 7;
    case 2: case 4: case 7: case 9: return v / 6;
    default: return -1;
    }
}


__declspec(dllexport) unsigned char fixture_data[1024] = {1};


#if defined(_M_IX86)
__declspec(dllexport) __declspec(naked) int __cdecl via_base(int key) {
    __asm {
        mov eax, 10000000h
        mov edx, [esp+4]
        mov eax, [eax+edx*4+1000h]
        ret
    }
}
__declspec(dllexport) __declspec(naked) int __cdecl via_field(int *record) {
    __asm {
        mov eax, [esp+4]
        mov eax, [eax+1000h]
        ret
    }
}
__declspec(dllexport) __declspec(naked) int __cdecl no_result(void) {
    __asm {
        mov ecx, 20
        ret
    }
}
API int result_user(void) { return no_result() + 2; }
#endif


API void write_marker(volatile unsigned *buf) { *buf = 0x90909090u; }
typedef struct Table { int (__cdecl *callback)(int arg); } Table;
API int indirect_use(Table *ops, int i) { return ops->callback(i) + 1; }
API int tagged_dispatch(int code, int v) { return code + v; }
API int pass_tag(int x) { return tagged_dispatch(1234, x) + 20; }

API int upstream(Record *p) { return reader(p) + 10; }

API int masked_flags(int k) { return k & 0x40; }


typedef struct Obj Obj;
typedef struct Slots { int (__cdecl *get)(Obj *, int); } Slots;
struct Obj { Slots *methods; int state; };
API int use_method(Obj *p, int i) { return p->methods->get(p,i) + 1; }
