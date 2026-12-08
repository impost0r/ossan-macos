/*
 * test_rwx_mem.c — Allocates memory and transitions it to RWX via mprotect.
 *
 * Direct PROT_READ|PROT_WRITE|PROT_EXEC mmap is blocked by Hardened Runtime
 * on modern macOS. Real JIT engines and exploits use the W^X transition:
 *   1. mmap RW
 *   2. write code
 *   3. mprotect to RX (or RWX if not following W^X)
 *
 * This test does the dangerous version (step 3 → RWX) which ossan should flag.
 *
 * Expected ossan output:
 *   [WARN ossan/rwx_mem] .../test_rwx_mem (pid: ...), allocated RWX memory ...
 *
 * Build:  cc -o test_rwx_mem test_rwx_mem.c
 * Run:    ./test_rwx_mem
 */
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <string.h>

int main(void) {
    size_t len = 4096;

    /* Step 1: Map RW memory. */
    void *mem = mmap(NULL, len,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED) {
        perror("mmap RW");
        return 1;
    }

    /* Step 2: Write some code into it. */
#if defined(__aarch64__)
    uint32_t ret_insn = 0xd65f03c0; /* RET */
    memcpy(mem, &ret_insn, sizeof(ret_insn));
#elif defined(__x86_64__)
    unsigned char ret_insn = 0xc3; /* RET */
    memcpy(mem, &ret_insn, sizeof(ret_insn));
#endif

    /* Step 3: Transition to RWX — this is what ossan should catch. */
    if (mprotect(mem, len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("mprotect RWX (expected on hardened binaries)");
        printf("[test] mprotect to RWX was blocked — this is the safe behavior.\n");
        printf("[test] To test rwx_mem pass, disable library validation or\n");
        printf("       sign with com.apple.security.cs.allow-unsigned-executable-memory\n");
        munmap(mem, len);
        return 0;
    }
    printf("[test] mprotect to RWX succeeded at %p (%zu bytes) — UNSAFE\n", mem, len);

    munmap(mem, len);
    return 0;
}
