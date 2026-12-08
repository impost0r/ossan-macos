/*
 * test_dylib_target.c — Target program for DYLD_INSERT_LIBRARIES injection.
 *
 * Expected ossan output:
 *   [ERROR ossan/dylib_hijack] .../test_dylib_target (pid: ...), process
 *   launched with DYLD_INSERT_LIBRARIES=... — injected libraries will
 *   execute in this process
 *
 * Build:  cc -o test_dylib_target test_dylib_target.c
 * Run:    DYLD_INSERT_LIBRARIES=./test_dylib.dylib ./test_dylib_target
 */
#include <stdio.h>
#include <unistd.h>

int main(void) {
    printf("[test_dylib_target] pid=%d uid=%d — running normally\n",
           getpid(), getuid());
    return 0;
}
