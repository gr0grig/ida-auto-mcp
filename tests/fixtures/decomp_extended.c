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
