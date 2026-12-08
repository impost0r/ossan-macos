/*
 * test_dylib.c — Shared library injected via DYLD_INSERT_LIBRARIES.
 *
 * Build:  cc -shared -o test_dylib.dylib test_dylib.c
 */
#include <stdio.h>

__attribute__((constructor))
static void injected_init(void) {
    printf("[test_dylib] constructor executed — dylib injection successful\n");
}
