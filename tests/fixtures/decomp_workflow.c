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
