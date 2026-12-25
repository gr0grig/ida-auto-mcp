#define API __declspec(dllexport) __declspec(noinline)
#define ACTION(i) API int action_##i(int x) { return x * 7 + i; }
ACTION(0) ACTION(1) ACTION(2) ACTION(3) ACTION(4) ACTION(5) ACTION(6) ACTION(7) ACTION(8) ACTION(9)
ACTION(10) ACTION(11) ACTION(12) ACTION(13) ACTION(14) ACTION(15) ACTION(16) ACTION(17) ACTION(18) ACTION(19)
ACTION(20) ACTION(21) ACTION(22) ACTION(23) ACTION(24) ACTION(25) ACTION(26) ACTION(27) ACTION(28) ACTION(29)
ACTION(30) ACTION(31) ACTION(32) ACTION(33) ACTION(34) ACTION(35) ACTION(36) ACTION(37) ACTION(38) ACTION(39)
ACTION(40) ACTION(41) ACTION(42) ACTION(43) ACTION(44) ACTION(45) ACTION(46) ACTION(47) ACTION(48) ACTION(49)
ACTION(50) ACTION(51) ACTION(52) ACTION(53) ACTION(54) ACTION(55) ACTION(56) ACTION(57) ACTION(58) ACTION(59)
ACTION(60) ACTION(61) ACTION(62) ACTION(63) ACTION(64) ACTION(65) ACTION(66) ACTION(67) ACTION(68) ACTION(69)
ACTION(70) ACTION(71) ACTION(72) ACTION(73) ACTION(74) ACTION(75) ACTION(76) ACTION(77) ACTION(78) ACTION(79)
ACTION(80) ACTION(81) ACTION(82) ACTION(83) ACTION(84) ACTION(85) ACTION(86) ACTION(87) ACTION(88) ACTION(89)
ACTION(90) ACTION(91) ACTION(92) ACTION(93) ACTION(94) ACTION(95) ACTION(96) ACTION(97) ACTION(98) ACTION(99)
ACTION(100) ACTION(101) ACTION(102) ACTION(103) ACTION(104) ACTION(105) ACTION(106) ACTION(107) ACTION(108) ACTION(109)
ACTION(110) ACTION(111) ACTION(112) ACTION(113) ACTION(114) ACTION(115) ACTION(116) ACTION(117) ACTION(118) ACTION(119)


typedef struct Entry { int kind; int amount; } Entry;
typedef struct Box { int marker; Entry items[3]; } Box;
__declspec(dllexport) Box ledger = {1};
API void assign_entry(Entry *p) { p->amount = 37; }
API void select_entry(Box *box) { Entry *alias=&box->items[2]; assign_entry(alias); }
API void update_ledger(void) { select_entry(&ledger); }
API int layer0(Entry *p) { return p->amount; }
#define LAYER(i,j) API int layer##i(Entry *p) { return layer##j(p)+i; }
LAYER(1,0) LAYER(2,1) LAYER(3,2) LAYER(4,3) LAYER(5,4) LAYER(6,5) LAYER(7,6) LAYER(8,7) LAYER(9,8) LAYER(10,9) LAYER(11,10) LAYER(12,11) LAYER(13,12)
__declspec(dllexport) unsigned char weights[8192] = {1,2,3};


typedef struct Hooks { void *reserved; int (__cdecl *read)(void *, int); } Hooks;
typedef struct Device { Hooks *methods; int extra; } Device;
API int use_hook(Device *dev,int arg) { return dev->methods->read((void *)dev,arg); }
API int unsafe_hook(Device *dev,int arg) { return dev->methods->read((void *)dev,arg)+dev->extra; }


typedef struct Options { unsigned flags; } Options;
API void set_mode(Options *obj) { obj->flags |= 0x60; }
API void clear_mode(Options *obj) { obj->flags &= ~0x40; }
API void set_one(Options *obj) { obj->flags |= 0x20; }
API void emit_pair(volatile unsigned char *p, unsigned value) {
    p[0]=0x66;
    p[1]=(unsigned char)(0x80 | (value & 31));
    p[2]=0x90;
}


API int test_size(int size) {return size > 1;}
API void touch_size(volatile int *size) { *size += 1; }
API int reader_size(int size) {
    volatile int empty = size == 0;
    int result = test_size(size);
    touch_size(&empty);
    return result + empty + result * empty;
}


API const char *label(void) {return "original-case-marker";}
API int tagValue(int x) {return x*2;}
API int callA(void) {return tagValue(7)+tagValue(12);}
API int callB(void) {return tagValue(7)*3;}
API int argument_copy(int base) {
    int copy = base;
    touch_size(&copy);
    return copy;
}
