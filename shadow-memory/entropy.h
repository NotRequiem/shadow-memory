#ifndef RNG_ENTROPY_H
#define RNG_ENTROPY_H

#include <windows.h>
#include <stdbool.h>

typedef struct {
    unsigned long long hardware_aslr;
    unsigned long long rdrand_val;
    unsigned long long rdseed_val;
    unsigned long long rdtsc_val;
    unsigned long long bcrypt_val;
    unsigned long long compile_salt;
} rng_entropy_t;

unsigned long long _rng_generate_random(unsigned long long min_val, unsigned long long max_val);

#endif