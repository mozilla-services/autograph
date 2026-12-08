#!/usr/bin/env sh

set -e

TARGET=${TARGET:-'http://127.0.0.1:8000'}
HAWK_USER=${HAWK_USER:-mac}
HAWK_SECRET=${HAWK_SECRET:-'xqgs8vppvbpif7h7m4arrq2b99uzo6djluyl0tvb9xxsxdbix6g1'}

test_dir=$(mktemp -d --suffix "macos_test")

echo "Performing macos signing tests with user: $HAWK_USER . Output in: $test_dir"

go run client.go -t "$TARGET" -u "$HAWK_USER" -p "$HAWK_SECRET" -k "mac1" -f "./macos_test_files/diskimage.dmg" -o "${test_dir}/diskimage.dmg"
go run client.go -t "$TARGET" -u "$HAWK_USER" -p "$HAWK_SECRET" -k "mac1" -f "./macos_test_files/installer.pkg" -o "${test_dir}/installer.pkg"
go run client.go -t "$TARGET" -u "$HAWK_USER" -p "$HAWK_SECRET" -k "mac2" -f "./macos_test_files/macho" -o "${test_dir}/macho"
