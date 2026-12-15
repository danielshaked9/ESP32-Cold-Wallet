/* Nano proof of work: nano_work <64 hex root> <16 hex difficulty>, prints the work value */
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint8_t root[32];
static uint64_t target, found;
static volatile int done;
static int threads;

static inline uint64_t rotr(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

/* blake2b with 8 byte output of nonce (8 bytes) followed by root (32 bytes) */
static uint64_t work_value(uint64_t nonce) {
    static const uint64_t iv[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                                   0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
    static const uint8_t s[12][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
        {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4}, {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
        {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13}, {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
        {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11}, {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
        {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5}, {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0},
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3}};
    uint64_t m[16] = {0}, v[16];
    m[0] = nonce;
    memcpy(&m[1], root, 32);
    for (int i = 0; i < 8; i++) v[i] = v[i + 8] = iv[i];
    v[0] ^= 0x01010008;
    v[12] ^= 40;
    v[14] = ~v[14];
#define G(a, b, c, d, x, y) \
    v[a] += v[b] + (x); v[d] = rotr(v[d] ^ v[a], 32); v[c] += v[d]; v[b] = rotr(v[b] ^ v[c], 24); \
    v[a] += v[b] + (y); v[d] = rotr(v[d] ^ v[a], 16); v[c] += v[d]; v[b] = rotr(v[b] ^ v[c], 63);
    for (int r = 0; r < 12; r++) {
        G(0, 4, 8, 12, m[s[r][0]], m[s[r][1]])    G(1, 5, 9, 13, m[s[r][2]], m[s[r][3]])
        G(2, 6, 10, 14, m[s[r][4]], m[s[r][5]])   G(3, 7, 11, 15, m[s[r][6]], m[s[r][7]])
        G(0, 5, 10, 15, m[s[r][8]], m[s[r][9]])   G(1, 6, 11, 12, m[s[r][10]], m[s[r][11]])
        G(2, 7, 8, 13, m[s[r][12]], m[s[r][13]])  G(3, 4, 9, 14, m[s[r][14]], m[s[r][15]])
    }
    return (iv[0] ^ 0x01010008) ^ v[0] ^ v[8];
}

#ifdef _WIN32
static DWORD WINAPI search(LPVOID arg) {
#else
static void *search(void *arg) {
#endif
    for (uint64_t n = (uintptr_t)arg + (uint64_t)time(NULL) * 0x9e3779b97f4a7c15ULL; !done; n += threads)
        if (work_value(n) >= target) { found = n; done = 1; }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3 || strlen(argv[1]) != 64) return 1;
    for (int i = 0; i < 32; i++)
        if (sscanf(argv[1] + 2 * i, "%2hhx", &root[i]) != 1) return 1;
    target = strtoull(argv[2], NULL, 16);
#ifdef _WIN32
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    threads = info.dwNumberOfProcessors;
    if (threads < 1 || threads > 64) threads = 4;
    HANDLE t[64];
    for (int i = 0; i < threads; i++) t[i] = CreateThread(NULL, 0, search, (LPVOID)(uintptr_t)i, 0, NULL);
    WaitForMultipleObjects(threads, t, TRUE, INFINITE);
#else
    threads = sysconf(_SC_NPROCESSORS_ONLN);
    if (threads < 1 || threads > 256) threads = 4;
    pthread_t t[256];
    for (int i = 0; i < threads; i++) pthread_create(&t[i], NULL, search, (void *)(uintptr_t)i);
    for (int i = 0; i < threads; i++) pthread_join(t[i], NULL);
#endif
    printf("%016llx\n", (unsigned long long)found);
    return 0;
}
