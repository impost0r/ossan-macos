/*
 * test_exec_safety.c — Minimal binary used by the test harness to trigger
 * exec_safety detections.
 *
 * The program itself does nothing dangerous. The test harness manipulates
 * its ownership and permissions before executing it as root:
 *
 *   1. chown to a non-root user, then sudo execute → "root executing
 *      binary owned by uid ..."
 *   2. chmod 0777, then sudo execute → "executing world-writable binary"
 *   3. chmod 0775 with a non-root group, then sudo execute → "executing
 *      group-writable binary"
 *
 * Build:  cc -o test_exec_safety test_exec_safety.c
 */
#include <stdio.h>
#include <unistd.h>

int main(void) {
    printf("[test_exec_safety] pid=%d uid=%d\n", getpid(), getuid());
    return 0;
}
