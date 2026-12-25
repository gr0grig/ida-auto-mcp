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
