/*
 * test_intercept_path.c — Opens a file through a path with non-root-writable
 * intermediary directories.
 *
 * The test harness creates:
 *   /tmp/ossan_test/attacker_dir/target.txt
 * where attacker_dir is owned by a non-root user. When this program runs as
 * root and opens that path, ossan should report that the path can be
 * intercepted because attacker_dir is writable by a non-root user.
 *
 * Expected ossan output:
 *   [WARN ossan/intercept_path] .../test_intercept_path (pid: ...),
 *   path may be intercepted via: ...
 *
 * Build:  cc -o test_intercept_path test_intercept_path.c
 * Run:    sudo ./test_intercept_path /tmp/ossan_test/attacker_dir/target.txt
 */
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <path>\n", argv[0]);
        return 1;
    }
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        perror("open");
        return 1;
    }
    printf("[test_intercept_path] opened %s (fd=%d) as uid=%d\n",
           argv[1], fd, getuid());
    close(fd);
    return 0;
}
