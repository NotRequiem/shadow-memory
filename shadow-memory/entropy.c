#include "entropy.h"

#include <immintrin.h>
#include <bcrypt.h>
#include <stdbool.h>

#if defined(_MSC_VER) || defined(__clang__)
    #pragma comment(lib, "bcrypt.lib")
#endif

static inline void _rng_cpuid(int cpu_info[4], int function_id, int sub_function_id) {
#if defined(_MSC_VER)
    __cpuidex(cpu_info, function_id, sub_function_id);
#else
    __asm__ volatile("cpuid"
        : "=a"(cpu_info[0]), "=b"(cpu_info[1]), "=c"(cpu_info[2]), "=d"(cpu_info[3])
        : "a"(function_id), "c"(sub_function_id));
#endif
}

static inline bool _rng_has_rdrand(void) {
    int cpu_info[4] = { 0 };
    _rng_cpuid(cpu_info, 1, 0);
    return (cpu_info[2] & (1 << 30)) != 0;
}

static inline bool _rng_has_rdseed(void) {
    int cpu_info[4] = { 0 };
    _rng_cpuid(cpu_info, 7, 0);
    return (cpu_info[1] & (1 << 18)) != 0;
}

#if defined(__GNUC__) || defined(__clang__)
    __attribute__((target("rdrnd,rdseed")))
#endif
static inline void _rng_collect_hardware_entropy(unsigned long long* rdrand_out, unsigned long long* rdseed_out) {
    unsigned long long rdrand_temp = 0;
    unsigned long long rdseed_temp = 0;
    if (_rng_has_rdrand()) {
        if (_rdrand64_step(&rdrand_temp) == 0) {
            rdrand_temp = 0;
        }
    }
    if (_rng_has_rdseed()) {
        if (_rdseed64_step(&rdseed_temp) == 0) {
            rdseed_temp = 0;
        }
    }
    *rdrand_out = rdrand_temp;
    *rdseed_out = rdseed_temp;
}

static inline unsigned long long _rng_get_compile_time_salt(void) {
    const char* time_str = __TIME__;
    unsigned long long hash = 0xCBF29CE484222325ULL;
    for (int i = 0; time_str[i] != '\0'; ++i) {
        hash ^= (unsigned char)time_str[i];
        hash *= 0x100000001B3ULL;
    }
    hash ^= __LINE__;
    return hash;
}

unsigned long long _rng_generate_random(unsigned long long min_val, unsigned long long max_val) {
    rng_entropy_t ent = { 0 };
    int stack_var = 0;
    ent.hardware_aslr = (unsigned long long) & stack_var ^ (unsigned long long) & _rng_generate_random;

    unsigned long long rdrand_val = 0;
    unsigned long long rdseed_val = 0;
    _rng_collect_hardware_entropy(&rdrand_val, &rdseed_val);

    if (rdrand_val == 0) {
        rdrand_val = GetTickCount64() ^ 0x5555555555555555ULL;
    }
    if (rdseed_val == 0) {
        rdseed_val = GetTickCount64() ^ 0xAAAAAAAAAAAAAAAAULL;
    }

    ent.rdrand_val = rdrand_val;
    ent.rdseed_val = rdseed_val;
    ent.rdtsc_val = __rdtsc();

    unsigned long long bcrypt_out = 0;
    NTSTATUS status = BCryptGenRandom(NULL, (PUCHAR)&bcrypt_out, sizeof(bcrypt_out), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status != 0) {
        bcrypt_out = 0;
    }
    ent.bcrypt_val = bcrypt_out;
    ent.compile_salt = _rng_get_compile_time_salt();

    __m128i v1 = _mm_loadu_si128((const __m128i*) & ent.hardware_aslr);
    __m128i v2 = _mm_loadu_si128((const __m128i*) & ent.rdseed_val);
    __m128i v3 = _mm_loadu_si128((const __m128i*) & ent.bcrypt_val);

    v1 = _mm_shuffle_epi32(v1, _MM_SHUFFLE(2, 3, 0, 1));
    v2 = _mm_shuffle_epi32(v2, _MM_SHUFFLE(1, 0, 3, 2));
    v3 = _mm_shuffle_epi32(v3, _MM_SHUFFLE(0, 1, 2, 3));

    __m128i xor_12 = _mm_xor_si128(v1, v2);
    __m128i xor_123 = _mm_xor_si128(xor_12, v3);
    __m128i sum = _mm_add_epi64(xor_12, xor_123);

    unsigned long long final_entropy = (unsigned long long)_mm_cvtsi128_si64(sum);

    if (max_val < min_val) {
        return min_val;
    }
    unsigned long long range = max_val - min_val + 1;
    return min_val + (final_entropy % range);
}