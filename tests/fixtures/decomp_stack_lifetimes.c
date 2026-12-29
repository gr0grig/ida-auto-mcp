#define API __declspec(dllexport) __declspec(noinline)
API int inspect(void *const *slot) { return *slot != 0; }

API __declspec(naked) void *reused(void *first, void *second) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 8
        mov eax, [ebp+8]
        mov [ebp-4], eax
        lea eax, [ebp-4]
        push eax
        call inspect
        add esp, 4
        mov [ebp-8], eax
        mov eax, [ebp+12]
        mov [ebp-4], eax
    again:
        cmp dword ptr [ebp-8], 0
        je use_slot
        inc dword ptr [ebp-8]
    use_slot:
        lea eax, [ebp-4]
        push eax
        call inspect
        add esp, 4
        cmp eax, 7
        je again
        mov eax, [ebp-4]
        mov esp, ebp
        pop ebp
        ret
    }
}

typedef struct { int a, b; } PairSlot;
API int fill_pair(PairSlot *slot) { slot->a = 3; slot->b = 4; return 5; }
API int read_pair(PairSlot *slot) { return slot->a + slot->b; }

API __declspec(naked) int reused_pair(void) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 8
        lea eax, [ebp-8]
        push eax
        call fill_pair
        add esp, 4
        lea eax, [ebp-8]
        push eax
        call read_pair
        add esp, 4
        lea eax, [ebp-8]
        push eax
        call fill_pair
        add esp, 4
        lea eax, [ebp-8]
        push eax
        call read_pair
        add esp, 4
        mov esp, ebp
        pop ebp
        ret
    }
}

/* Copy a 16-byte range over a 24-byte builder at the same stack address. */
API __declspec(naked) int reused_range(void *source) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 24
        mov dword ptr [ebp-24], 0
        lea eax, [ebp-24]
        push eax
        call fill_pair
        add esp, 4
        mov eax, [ebp+8]
        movups xmm0, [eax]
        movups [ebp-24], xmm0
        lea eax, [ebp-24]
        push eax
        call read_pair
        add esp, 4
        mov esp, ebp
        pop ebp
        ret
    }
}

API __declspec(naked) int mixed_range(void *source) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 24
        mov dword ptr [ebp-24], 0
        lea eax, [ebp-24]
        push eax
        call fill_pair
        add esp, 4
        mov eax, [ebp+8]
        movups xmm0, [eax]
        movups [ebp-24], xmm0
        mov dword ptr [ebp-16], 7
        lea eax, [ebp-24]
        push eax
        call read_pair
        add esp, 4
        mov esp, ebp
        pop ebp
        ret
    }
}

API __declspec(naked) int reused_iterator(void) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 16
        lea eax, [ebp-16]
        push eax
        call fill_pair
        add esp, 4
        mov eax, [ebp-16]
        mov edx, [eax+4]
        mov ecx, [eax+8]
        mov dword ptr [ebp-16], edx
        mov dword ptr [ebp-12], ecx
        mov dword ptr [ebp-8], 7
        mov dword ptr [ebp-4], 0
        lea eax, [ebp-16]
        push eax
        call read_pair
        add esp, 4
        mov esp, ebp
        pop ebp
        ret
    }
}

API __declspec(naked) int tail_pair(int low, int high) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 8
        mov dword ptr [ebp-8], 0
        lea eax, [ebp-8]
        push eax
        call fill_pair
        add esp, 4
        mov ecx, [ebp+8]
        mov edx, [ebp+12]
        mov [ebp-4], edx
        lea eax, [ebp-8]
        mov [ebp-8], ecx
        push eax
        call read_pair
        add esp, 4
        mov esp, ebp
        pop ebp
        ret
    }
}

API __declspec(naked) int tail_only(int low, int high) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 8
        mov dword ptr [ebp-8], 0
        lea eax, [ebp-8]
        push eax
        call fill_pair
        add esp, 4
        mov ecx, [ebp+8]
        mov edx, [ebp+12]
        mov [ebp-4], edx
        lea eax, [ebp-8]
        push eax
        call read_pair
        add esp, 4
        mov esp, ebp
        pop ebp
        ret
    }
}
