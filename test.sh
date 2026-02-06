#!/bin/bash
#
# minidns テストスクリプト
# 使い方: ./test.sh [ポート]  (デフォルト: 5153)
#

PORT="${1:-5153}"
PASS=0
FAIL=0
SERVER_PID=""

cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null
        wait "$SERVER_PID" 2>/dev/null
    fi
}
trap cleanup EXIT

# --- ヘルパー ---

assert_eq() {
    local label="$1" expected="$2" actual="$3"
    if [ "$expected" = "$actual" ]; then
        printf "  PASS: %s\n" "$label"
        PASS=$((PASS + 1))
    else
        printf "  FAIL: %s\n" "$label"
        printf "    expected: %s\n" "$expected"
        printf "    actual:   %s\n" "$actual"
        FAIL=$((FAIL + 1))
    fi
}

assert_contains() {
    local label="$1" needle="$2" haystack="$3"
    if echo "$haystack" | grep -qF "$needle"; then
        printf "  PASS: %s\n" "$label"
        PASS=$((PASS + 1))
    else
        printf "  FAIL: %s\n" "$label"
        printf "    expected to contain: %s\n" "$needle"
        printf "    actual output:       %s\n" "$haystack"
        FAIL=$((FAIL + 1))
    fi
}

dig_short() {
    dig @127.0.0.1 -p "$PORT" "$@" +short +timeout=2 +tries=1 2>/dev/null
}

dig_status() {
    dig @127.0.0.1 -p "$PORT" "$@" +timeout=2 +tries=1 2>/dev/null \
        | sed -n 's/.*status: \([A-Z]*\).*/\1/p'
}

dig_ancount() {
    dig @127.0.0.1 -p "$PORT" "$@" +timeout=2 +tries=1 2>/dev/null \
        | sed -n 's/.*ANSWER: \([0-9]*\).*/\1/p'
}

dig_flags() {
    dig @127.0.0.1 -p "$PORT" "$@" +timeout=2 +tries=1 2>/dev/null \
        | grep "^;; flags:" | head -1
}

# --- ビルド ---

echo "=== Build ==="
make -C "$(dirname "$0")" >/dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "  FAIL: build failed"
    exit 1
fi
echo "  OK"
echo ""

# --- サーバー起動 ---

echo "=== Starting server on port $PORT ==="
"$(dirname "$0")/minidns" "$PORT" >/dev/null 2>&1 &
SERVER_PID=$!
sleep 0.5

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "  FAIL: server did not start"
    exit 1
fi
echo "  OK (pid=$SERVER_PID)"
echo ""

# --- テスト ---

echo "=== Test: A record ==="
result=$(dig_short example.com A)
assert_eq "example.com A returns correct IP" "93.184.216.34" "$result"
echo ""

echo "=== Test: AAAA record ==="
result=$(dig_short example.com AAAA)
assert_eq "example.com AAAA returns correct IPv6" \
    "2606:2800:220:1:248:1893:25c8:1946" "$result"
echo ""

echo "=== Test: CNAME record (www) ==="
result=$(dig_short www.example.com CNAME)
assert_eq "www.example.com CNAME returns target" "example.com." "$result"
echo ""

echo "=== Test: CNAME record (blog) ==="
result=$(dig_short blog.example.com CNAME)
assert_eq "blog.example.com CNAME returns target" "example.com." "$result"
echo ""

echo "=== Test: mail.example.com A ==="
result=$(dig_short mail.example.com A)
assert_eq "mail.example.com A returns correct IP" "93.184.216.35" "$result"
echo ""

echo "=== Test: NXDOMAIN ==="
result=$(dig_status nonexistent.com A)
assert_eq "nonexistent.com returns NXDOMAIN" "NXDOMAIN" "$result"
echo ""

echo "=== Test: Name exists but type missing (NOERROR, 0 answers) ==="
status=$(dig_status mail.example.com AAAA)
ancount=$(dig_ancount mail.example.com AAAA)
assert_eq "mail.example.com AAAA status is NOERROR" "NOERROR" "$status"
assert_eq "mail.example.com AAAA answer count is 0" "0" "$ancount"
echo ""

echo "=== Test: AA flag is set ==="
flags=$(dig_flags example.com A)
assert_contains "response has aa flag" " aa " "$flags"
echo ""

echo "=== Test: case insensitive lookup ==="
result=$(dig_short EXAMPLE.COM A)
assert_eq "EXAMPLE.COM (uppercase) resolves" "93.184.216.34" "$result"
echo ""

# --- 結果 ---

echo "=============================="
echo "Results: $PASS passed, $FAIL failed"
echo "=============================="

[ "$FAIL" -eq 0 ]
