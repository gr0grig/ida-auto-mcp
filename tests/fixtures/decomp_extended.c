#define API __declspec(dllexport) __declspec(noinline)
volatile unsigned shared_count=19;
API void observe(volatile unsigned *ptr) { *ptr+=1; }
API int read_index(unsigned x) {
    unsigned local = shared_count + x;
    observe(&local);
    return local * local + 1;
}
API void store_chunks(volatile unsigned char *p) {
    p[0]=0x66;
    p[1]=0x90;
    p[2]=0x90;
}
typedef struct Record { int count; int limit; } Record;
API int bump(Record *p) { return ++p->count; }
API int forward(Record *p) { return bump(p) + 1; }
API int chain(Record *p) { return forward(p) + 3; }
typedef int (__cdecl *Callback)(Record *p);
API int invoke(Callback op, Record *p) { return op(p) + 12; }
typedef struct Ops { Callback jump; } Ops;
API int dispatch(Ops **ops, Record *p) { return (*ops)->jump(p) + 13; }
API int result_use(unsigned n) { return read_index(n) + 3; }
API int zero(int i) { return i+1; }
API int nothrow(void) {return 1;}
__declspec(dllexport) unsigned char blob[4096] = {0, 1, 0, 3};


#ifdef _M_IX86
API __declspec(naked) int recover_store(void) {
    __asm {
        push ebp
        mov ebp,esp
        sub esp,8
        mov dword ptr [ebp-8],7
        mov dword ptr [ebp-4],12
        mov dword ptr [ebp-8],9
        lea eax,[ebp-8]
        push eax
        call observe
        add esp,4
        mov eax,[ebp-8]
        add eax,[ebp-4]
        mov esp,ebp
        pop ebp
        ret
    }
}
API __declspec(naked) int arg_slot(unsigned a, unsigned b) {
    __asm {
        push ebp
        mov ebp,esp
        lea eax,[ebp+8]
        push eax
        call observe
        add esp,4
        mov eax,[ebp+12]
        mov [ebp+8],eax
        lea eax,[ebp+8]
        push eax
        call observe
        add esp,4
        mov eax,[ebp+8]
        pop ebp
        ret
    }
}
API __declspec(naked) int regs(int a,int b) {
    __asm {
        push esi
        push edi
        mov esi,[esp+12]
        inc esi
        push esi
        call zero
        add esp,4
        mov edi,eax
        mov esi,[esp+16]
        dec esi
        push esi
        call zero
        add esp,4
        add eax,edi
        pop edi
        pop esi
        ret
    }
}
#endif
API int call_table(const void *p, int count, int size) { return p!=0 ? count+size : 0; }
API int table_caller(void) { return call_table(blob,8,16)+1; }


API int repeat(int a,int b) {
    int first=zero(a);
    if(first>0) observe((volatile unsigned*)&shared_count);
    int second=zero(b);
    if(second>0) observe((volatile unsigned*)&shared_count);
    return second;
}
API int branch(int a,int b) {
    int v=zero(a);
    if(v>=0 && v<10) shared_count+=v;
    v=zero(b);
    if(v>=100 && v<200) shared_count-=v;
    return v+1;
}
