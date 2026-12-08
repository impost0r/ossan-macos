#!/bin/bash
#
# run_tests.sh — Build test fixtures and exercise every ossan pass.
#
# Prerequisites:
#   - ossan built and signed:  make sign  (from project root)
#   - Run this script as root: sudo tests/run_tests.sh
#
# The script starts ossan in the background, runs each test case, then
# kills ossan and prints the captured reports.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
OSSAN="$PROJECT_DIR/.build/debug/ossan"
LOG="/tmp/ossan_test_output.log"
BUILD_DIR="$SCRIPT_DIR/build"
FIXTURE_DIR="/tmp/ossan_test_fixtures"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

pass_count=0
fail_count=0

# ── helpers ──────────────────────────────────────────────────────────

cleanup() {
    # Kill ossan if still running.
    if [[ -n "${OSSAN_PID:-}" ]] && kill -0 "$OSSAN_PID" 2>/dev/null; then
        kill "$OSSAN_PID" 2>/dev/null || true
        wait "$OSSAN_PID" 2>/dev/null || true
    fi
    rm -rf "$FIXTURE_DIR" "$BUILD_DIR"
}
trap cleanup EXIT

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}ERROR: must run as root (sudo $0)${RESET}"
        exit 1
    fi
}

check_ossan() {
    if [[ ! -x "$OSSAN" ]]; then
        echo -e "${RED}ERROR: ossan not found at $OSSAN${RESET}"
        echo "Run 'make sign' from project root first."
        exit 1
    fi
}

build_fixtures() {
    echo -e "${CYAN}── Building test fixtures ──${RESET}"
    mkdir -p "$BUILD_DIR"
    cc -o "$BUILD_DIR/test_rwx_mem"          "$SCRIPT_DIR/test_rwx_mem.c"
    cc -o "$BUILD_DIR/test_exec_safety"      "$SCRIPT_DIR/test_exec_safety.c"
    cc -o "$BUILD_DIR/test_intercept_path"   "$SCRIPT_DIR/test_intercept_path.c"
    cc -o "$BUILD_DIR/test_dylib_target"     "$SCRIPT_DIR/test_dylib_target.c"
    cc -shared -o "$BUILD_DIR/test_dylib.dylib" "$SCRIPT_DIR/test_dylib.c"
    # Sign test_rwx_mem with entitlement to allow RWX mprotect.
    codesign --force --sign - --entitlements "$SCRIPT_DIR/test_rwx_mem.entitlements" \
        "$BUILD_DIR/test_rwx_mem" 2>/dev/null
    echo "  Built $(ls "$BUILD_DIR" | wc -l | tr -d ' ') artifacts in $BUILD_DIR"
}


# Check if ossan produced a report matching a pattern.
# Usage: expect_report <test_name> <grep_pattern>
expect_report() {
    local name="$1"
    local pattern="$2"
    # Give ossan a moment to flush.
    sleep 0.5
    if grep -q "$pattern" "$LOG" 2>/dev/null; then
        echo -e "  ${GREEN}PASS${RESET} $name"
        ((pass_count++)) || true
    else
        echo -e "  ${RED}FAIL${RESET} $name  (no report matching: $pattern)"
        ((fail_count++)) || true
    fi
}

# ── test cases ───────────────────────────────────────────────────────

test_rwx_mem() {
    echo -e "\n${BOLD}[1/5] rwx_mem — RWX mmap detection${RESET}"
    if "$BUILD_DIR/test_rwx_mem" 2>&1 | grep -q 'UNSAFE'; then
        expect_report "RWX mmap detected" "ossan/rwx_mem.*allocated RWX memory"
    fi
}

test_exec_safety_nonroot_owner() {
    echo -e "\n${BOLD}[2/5] exec_safety — root executing non-root-owned binary${RESET}"
    # Copy the binary and chown to a regular user (uid 501 = first macOS user).
    local bin="$FIXTURE_DIR/exec_nonroot"
    mkdir -p "$FIXTURE_DIR"
    cp "$BUILD_DIR/test_exec_safety" "$bin"
    chown 501:20 "$bin"
    chmod 755 "$bin"
    "$bin" >/dev/null 2>&1 || true
    expect_report "non-root-owned exec by root" "ossan/exec_safety.*root executing binary owned by uid"
}

test_exec_safety_world_writable() {
    echo -e "\n${BOLD}[3/5] exec_safety — world-writable binary execution${RESET}"
    local bin="$FIXTURE_DIR/exec_worldwrite"
    mkdir -p "$FIXTURE_DIR"
    cp "$BUILD_DIR/test_exec_safety" "$bin"
    chown root:wheel "$bin"
    chmod 0777 "$bin"
    "$bin" >/dev/null 2>&1 || true
    expect_report "world-writable exec detected" "ossan/exec_safety.*world-writable binary"
}

test_dylib_hijack() {
    echo -e "\n${BOLD}[4/5] dylib_hijack — DYLD_INSERT_LIBRARIES injection${RESET}"
    DYLD_INSERT_LIBRARIES="$BUILD_DIR/test_dylib.dylib" \
        "$BUILD_DIR/test_dylib_target" >/dev/null 2>&1 || true
    expect_report "DYLD_INSERT_LIBRARIES detected" "ossan/dylib_hijack.*DYLD_INSERT_LIBRARIES"
}

test_intercept_path() {
    echo -e "\n${BOLD}[5/5] intercept_path — path interception via non-root directory${RESET}"
    local base="$FIXTURE_DIR/intercept"
    local attacker_dir="$base/attacker_owned"
    local target_file="$attacker_dir/secret.conf"
    mkdir -p "$attacker_dir"
    echo "sensitive data" > "$target_file"
    # Make the intermediary directory owned by a non-root user.
    chown 501:20 "$attacker_dir"
    chmod 755 "$attacker_dir"
    # Open as root through the attacker-controlled path.
    "$BUILD_DIR/test_intercept_path" "$target_file" >/dev/null 2>&1 || true
    expect_report "path interception detected" "ossan/intercept_path.*intercepted"
}

# ── main ─────────────────────────────────────────────────────────────

main() {
    check_root
    check_ossan
    build_fixtures

    echo $BUILD_DIR

    test_rwx_mem
    test_exec_safety_nonroot_owner
    test_exec_safety_world_writable
    test_dylib_hijack
    test_intercept_path


    echo -e "\n${CYAN}── Results ──${RESET}"
    echo -e "  ${GREEN}Passed: $pass_count${RESET}  ${RED}Failed: $fail_count${RESET}"

    echo -e "\n${CYAN}── Full ossan output ──${RESET}"
    grep "ossan/" "$LOG" 2>/dev/null || echo "  (no reports captured)"

    if [[ $fail_count -gt 0 ]]; then
        echo -e "\n${YELLOW}── Raw log (for debugging) ──${RESET}"
        cat "$LOG"
        exit 1
    fi
}

main "$@"
