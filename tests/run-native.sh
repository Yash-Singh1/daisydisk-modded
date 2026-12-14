#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
test_dir=$(mktemp -d "${TMPDIR:-/tmp}/daisydisk-tests.XXXXXX")
trap 'rm -rf "$test_dir"' EXIT

xcrun clang -fobjc-arc -fblocks -Wall -Wextra -Werror -Wno-unused-parameter \
    -mmacosx-version-min=12.0 -dynamiclib -framework Cocoa -framework QuartzCore \
    -framework UniformTypeIdentifiers native/DaisyDiskLocal.m native/Reports.m \
    -o "$test_dir/DaisyDiskLocal.dylib"
xcrun clang -fobjc-arc -fblocks -Wall -Wextra -Werror -Wno-unused-parameter \
    -mmacosx-version-min=12.0 -framework Cocoa -framework UniformTypeIdentifiers \
    tests/ReportTests.m -o "$test_dir/report-tests"
"$test_dir/report-tests" "$test_dir/sample.daisydisk-report"
