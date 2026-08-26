#ifndef MM_PROTECT_H
#define MM_PROTECT_H

#include "entropy.h"

#include <windows.h>
#include <immintrin.h>
#include <stdbool.h>

#if defined(_MSC_VER)
    #define __force_inline __forceinline
#elif defined(__GNUC__) || defined(__clang__)
    #define __force_inline __attribute__((always_inline)) inline
#else
    #define __force_inline inline
#endif

#if !defined(__vectorcall)
    #if defined(_MSC_VER) || defined(__clang__)
        #define __vectorcall __vectorcall
    #elif defined(__GNUC__) && (defined(__i386__) || defined(__x86_64__))
        #define __vectorcall __attribute__((vectorcall))
    #else
        #define __vectorcall
    #endif
#endif

#if defined(_MSC_VER)
    #define __fastexit(code) __fastfail(code)
#else
    static __force_inline void __fastexit(unsigned int code) {
        __asm__ volatile("int $0x29" :: "a"(code) : "memory");
        __builtin_unreachable();
    }
#endif

extern void* g_original_page;
extern size_t g_page_size;
extern void** g_clones;
extern int g_num_clones;
extern volatile LONG g_time_to_guard;
extern volatile LONG g_signal_flag;

static __force_inline unsigned long long __getcounter(void) {
    unsigned long long multiplier = *(volatile unsigned int*)0x7FFE0004;
    unsigned int high, low;
    do {
        high = *(volatile unsigned int*)0x7FFE0324;
        low = *(volatile unsigned int*)0x7FFE0320;
    } while (high != *(volatile unsigned int*)0x7FFE0328);
    unsigned long long ticks = ((unsigned long long)high << 32) | low;
    return (ticks * multiplier) >> 24;
}

static __force_inline void __vectorcall __memcpy(void* dest, const void* src, size_t n) {
    unsigned char* d = (unsigned char*)dest;
    const unsigned char* s = (const unsigned char*)src;
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        __m128i m = _mm_loadu_si128((const __m128i*)(s + i));
        _mm_storeu_si128((__m128i*)(d + i), m);
    }
    for (; i < n; ++i) {
        d[i] = s[i];
    }
}

static __force_inline int __vectorcall __memcmp(const void* s1, const void* s2, size_t n) {
    const unsigned char* p1 = (const unsigned char*)s1;
    const unsigned char* p2 = (const unsigned char*)s2;
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        __m128i m1 = _mm_loadu_si128((const __m128i*)(p1 + i));
        __m128i m2 = _mm_loadu_si128((const __m128i*)(p2 + i));
        __m128i cmp = _mm_cmpeq_epi8(m1, m2);
        int mask = _mm_movemask_epi8(cmp);
        if (mask != 0xFFFF) {
            for (size_t j = 0; j < 16; ++j) {
                if (p1[i + j] != p2[i + j]) {
                    return (p1[i + j] < p2[i + j]) ? -1 : 1;
                }
            }
        }
    }
    for (; i < n; ++i) {
        if (p1[i] != p2[i]) {
            return (p1[i] < p2[i]) ? -1 : 1;
        }
    }
    return 0;
}

static __force_inline int _mm_compare_shadows(void* original, void** clones, int num_shadows, size_t page_size) {
    if (num_shadows < 1) {
        return 0;
    }
    for (int i = 0; i < num_shadows - 1; ++i) {
        if (__memcmp(clones[i], clones[i + 1], page_size) != 0) {
            return -1;
        }
    }
    if (__memcmp(original, clones[0], page_size) != 0) {
        return 1;
    }
    return 0;
}

static _inline uintptr_t _mm_get_module(uintptr_t module_base) {
    if (module_base == 0) {
        return 0;
    }

    __try {
        PIMAGE_DOS_HEADER dos_header = (PIMAGE_DOS_HEADER)module_base;
        if (dos_header->e_magic == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS nt_headers = (PIMAGE_NT_HEADERS)(module_base + dos_header->e_lfanew);
            if (nt_headers->Signature == IMAGE_NT_SIGNATURE) {
                return module_base + nt_headers->OptionalHeader.SizeOfImage;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
    return 0;
}

static __force_inline void* _mm_create_shadows(uintptr_t reference_addr, bool search_higher) {
    SYSTEM_INFO sys_info;
    GetSystemInfo(&sys_info);
    DWORD granularity = sys_info.dwAllocationGranularity;
    DWORD page_size = sys_info.dwPageSize;

    MEMORY_BASIC_INFORMATION ref_mbi;
    if (!VirtualQuery((LPCVOID)reference_addr, &ref_mbi, sizeof(ref_mbi))) {
        return ((void*)0);
    }

    DWORD original_protect = ref_mbi.Protect;
    uintptr_t module_base = (uintptr_t)ref_mbi.AllocationBase;
    uintptr_t module_end = _mm_get_module(module_base);

    if (module_end > module_base) {
        for (uintptr_t target = module_base; target < module_end; target += granularity) {
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery((LPCVOID)target, &mbi, sizeof(mbi))) {
                if (mbi.State == MEM_FREE) {
                    if (target + page_size <= module_end) {
                        void* alloc = VirtualAlloc((LPVOID)target, page_size, MEM_COMMIT | MEM_RESERVE, original_protect);
                        if (alloc) {
                            return alloc;
                        }
                    }
                }
            }
        }
    }

    uintptr_t current = reference_addr - (reference_addr % granularity);
    for (int attempt = 1; attempt < 1000; ++attempt) {
        uintptr_t target = search_higher ?
            (current + ((uintptr_t)attempt * (uintptr_t)granularity)) :
            (current - ((uintptr_t)attempt * (uintptr_t)granularity));

        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)target, &mbi, sizeof(mbi))) {
            if (mbi.State == MEM_FREE) {
                void* alloc = VirtualAlloc((LPVOID)target, page_size, MEM_COMMIT | MEM_RESERVE, original_protect);
                if (alloc) {
                    return alloc;
                }
            }
        }
    }

    return NULL;
}

static inline LONG CALLBACK _mm_shadow_handler(PEXCEPTION_POINTERS exception_info) {
    if (exception_info->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        ULONG_PTR fault_addr = exception_info->ExceptionRecord->ExceptionInformation[1];
        bool is_original = (fault_addr >= (uintptr_t)g_original_page && fault_addr < (uintptr_t)g_original_page + g_page_size);
        bool is_clone = false;
        for (int i = 0; i < g_num_clones; ++i) {
            if (fault_addr >= (uintptr_t)g_clones[i] && fault_addr < (uintptr_t)g_clones[i] + g_page_size) {
                is_clone = true;
                break;
            }
        }
        if (!is_original && !is_clone) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        uintptr_t rip = exception_info->ContextRecord->Rip;
        bool rip_in_clone = false;
        for (int i = 0; i < g_num_clones; ++i) {
            if (rip >= (uintptr_t)g_clones[i] && rip < (uintptr_t)g_clones[i] + g_page_size) {
                rip_in_clone = true;
                break;
            }
        }
        if (rip_in_clone) {
            __fastexit(7);
        }
        _InterlockedExchange(&g_time_to_guard, 1);
        _InterlockedExchange(&g_signal_flag, 1);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static inline DWORD __stdcall _mm_shadow_thread(LPVOID lp_param) {
    while (1) {
        if (_InterlockedOr(&g_time_to_guard, 0) == 1) {
            int wait_seconds = (int)_rng_generate_random(15, 60);
            ULONGLONG start_tick = __getcounter();
            ULONGLONG wait_ms = (ULONGLONG)wait_seconds * 1000;
            while (__getcounter() - start_tick < wait_ms) {
                int status = _mm_compare_shadows(g_original_page, g_clones, g_num_clones, g_page_size);
                if (status == -1) {
                    __fastexit(7);
                }
                else if (status == 1) {
                    for (int i = 0; i < g_num_clones; ++i) {
                        __memcpy(g_clones[i], g_original_page, g_page_size);
                    }
                }
                _mm_pause();
                SwitchToThread();
            }
            DWORD old_protect;
            VirtualProtect(g_original_page, g_page_size, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old_protect);
            for (int i = 0; i < g_num_clones; ++i) {
                VirtualProtect(g_clones[i], g_page_size, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old_protect);
            }
            _InterlockedExchange(&g_time_to_guard, 0);
            while (_InterlockedCompareExchange(&g_signal_flag, 0, 1) != 1) {
                _mm_pause();
                SwitchToThread();
            }
        }
        else {
            int status = _mm_compare_shadows(g_original_page, g_clones, g_num_clones, g_page_size);
            if (status == -1) {
                __fastexit(7);
            }
            else if (status == 1) {
                for (int i = 0; i < g_num_clones; ++i) {
                    __memcpy(g_clones[i], g_original_page, g_page_size);
                }
            }
            _mm_pause();
            SwitchToThread();
        }
    }
    return 0;
}

static void _mm_protect(const void* original_page_base) 
{
    g_original_page = original_page_base;
    SYSTEM_INFO sys_info;
    GetSystemInfo(&sys_info);
    g_page_size = sys_info.dwPageSize;
    g_num_clones = (int)_rng_generate_random(3, 6);
    g_clones = (void**)malloc(sizeof(void*) * g_num_clones);
    if (!g_clones) {
        __fastexit(1);
    }
    g_clones[0] = _mm_create_shadows((uintptr_t)g_original_page, false);
    if (g_clones[0]) {
        __memcpy(g_clones[0], g_original_page, g_page_size);
    }
    else {
        __fastexit(1);
    }
    g_clones[1] = _mm_create_shadows((uintptr_t)g_original_page, true);
    if (g_clones[1]) {
        __memcpy(g_clones[1], g_original_page, g_page_size);
    }
    else {
        __fastexit(1);
    }
    for (int i = 2; i < g_num_clones; ++i) {
        bool search_higher = (_rng_generate_random(0, 1) == 1) ? true : false;
        g_clones[i] = _mm_create_shadows((uintptr_t)g_original_page, search_higher);
        if (g_clones[i]) {
            __memcpy(g_clones[i], g_original_page, g_page_size);
        }
        else {
            __fastexit(1);
        }
    }
    AddVectoredExceptionHandler(1, _mm_shadow_handler);
    InterlockedExchange(&g_time_to_guard, 1);
    CreateThread(NULL, 0, _mm_shadow_thread, NULL, 0, NULL);
}

#endif