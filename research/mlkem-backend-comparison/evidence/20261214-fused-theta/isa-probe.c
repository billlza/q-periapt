#include <stdio.h>
int main(void)
{
    const int avx2 = __builtin_cpu_supports("avx2") != 0;
    const int bmi2 = __builtin_cpu_supports("bmi2") != 0;
    const int popcnt = __builtin_cpu_supports("popcnt") != 0;
    const int ssse3 = __builtin_cpu_supports("ssse3") != 0;
    const int sse41 = __builtin_cpu_supports("sse4.1") != 0;
    const int avx512f = __builtin_cpu_supports("avx512f") != 0;
    const int avx512vl = __builtin_cpu_supports("avx512vl") != 0;
    const int avx512dq = __builtin_cpu_supports("avx512dq") != 0;
    const int admitted = avx2 && bmi2 && popcnt && ssse3 && sse41 &&
                         avx512f && avx512vl && avx512dq;
    printf("{\"avx2\":%d,\"bmi2\":%d,\"popcnt\":%d,\"ssse3\":%d,"
           "\"sse4.1\":%d,\"avx512f\":%d,\"avx512vl\":%d,\"avx512dq\":%d,"
           "\"native_admitted\":%d}\n", avx2, bmi2, popcnt, ssse3,
           sse41, avx512f, avx512vl, avx512dq, admitted);
    if (!admitted) {
        fputs("Native AVX2 and AVX-512F/VL/DQ CPU/OS support is required.\n", stderr);
    }
    return admitted ? 0 : 1;
}
