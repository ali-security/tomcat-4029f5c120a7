#!/usr/bin/env bash
# Prints one line per skipped test (with its reason), one line per failure/error,
# skip groups and a TOTALS line, parsed from Ant's plain-text JUnit reports.
set -uo pipefail
cd output/build/logs 2>/dev/null || { echo "No test logs directory"; exit 0; }
ls TEST-*.txt > /dev/null 2>&1 || { echo "No test report files"; exit 0; }
JDK_MAJOR=$(java -version 2>&1 | awk -F'"' '/version/ {split($2, v, "."); print v[1]; exit}')
# The OpenSSL FFM (panama) implementation is compiled only when the ant command sets
# java-ffm.home. When it is absent, every OpenSSL-FFM test variant skips through
# TesterSupport.configureSSLImplementation -> Assume.assumeTrue(OpenSSLLifecycleListener.isAvailable()),
# which logs "ClassNotFoundException: org.apache.tomcat.util.net.openssl.panama.OpenSSLLibrary".
FFM=0
if [ -f ../../classes/org/apache/tomcat/util/net/openssl/panama/OpenSSLLibrary.class ]; then FFM=1; fi
if [ "$FFM" = 0 ]; then
  echo "NOTE: this job's ant command does not set java-ffm.home, so the OpenSSL FFM (panama) classes are not compiled here and the OpenSSL-FFM test variants skip; the Full_Tests legs set -Djava-ffm.home and run those variants."
fi
awk -v jdk="$JDK_MAJOR" -v ffm="$FFM" '
  function assume_src(s, m,    cls, f, line, inm, out, v) {
    cls = s; sub(/\.(NIO2?|APR)$/, "", cls); gsub(/\./, "/", cls); f = "../../../test/" cls ".java"
    sub(/\[.*$/, "", m); inm = 0; out = ""
    while ((getline line < f) > 0) {
      if (index(line, "void " m "(")) inm = 1
      if (inm && line ~ /Assume\./) { out = line; break }
    }
    close(f); gsub(/^[ \t]+/, "", out)
    if (out == "") return "assumption source line not found"
    if (out ~ /assumeFalse\(JreCompat\.isJre[0-9]+Available\(\)\)/ && match(out, /isJre[0-9]+Available/)) {
      v = substr(out, RSTART + 5, RLENGTH - 14)
      return "source: " out " -- the test only applies to Java older than " v " and this suite runs on JDK " jdk
    }
    return "source: " out
  }
  FNR == 1 { suite = FILENAME; sub(/^TEST-/, "", suite); sub(/\.txt$/, "", suite); nsuites++; last = "" }
  /^Tests run: / { l = $0; gsub(",", "", l); split(l, a, " "); t += a[3]; f += a[5]; e += a[7]; s += a[9] }
  /^Testcase: / { tc++; full = $0; sub(/^Testcase: /, "", full); sub(/ took [0-9.]+ sec$/, "", full); last = full }
  /^\tSKIPPED/ { r = $0; sub(/^\tSKIPPED:? ?/, "", r); if (r == "") r = "(no message)"; if (ffm == 0 && last ~ /FFM|panama/) r = r " -- OpenSSL FFM variant: org.apache.tomcat.util.net.openssl.panama is not compiled in this job (no java-ffm.home), so OpenSSLLifecycleListener.isAvailable() is false (ClassNotFoundException panama.OpenSSLLibrary); this variant runs in the Full_Tests legs"; else if (r ~ /^got: / || r == "(no message)") r = r " -- " assume_src(suite, last); printf "SKIPPED %s :: %s -- reason: %s\n", suite, last, r; grp[suite " -- " r]++ }
  /^\tFAILED/ { printf "FAILED %s :: %s\n", suite, last; ctx = 2; next }
  /^\tCaused an ERROR/ { printf "ERROR %s :: %s\n", suite, last; ctx = 2; next }
  ctx > 0 { printf "    | %s\n", substr($0, 1, 300); ctx-- }
  END {
    for (k in grp) printf "SKIP-GROUP %d x %s\n", grp[k], k
    printf "TOTALS: suites=%d tests=%d passed=%d failures=%d errors=%d skipped=%d (testcase lines=%d)\n", nsuites, t, t - f - e - s, f, e, s, tc
  }
' TEST-*.txt
for fn in TEST-*.txt; do grep -aq "^Tests run: " "$fn" || echo "NOTE: $fn has no Tests run header; its testcases are counted in testcase lines above"; done
