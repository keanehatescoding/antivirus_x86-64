#!/usr/bin/env bash
#
# tests/test_quarantine_meta_escape.sh - behavioral test for the
# percent-escaping of attacker-influenced filenames in avd's quarantine
# sidecar (write_quarantine_meta()/read_quarantine_meta()) and in the
# tab/newline-framed control rows built from it (issue #59).
#
# A Linux filename may legally contain '\t' and '\n'. Before the fix a
# newline made write_quarantine_meta() refuse the sidecar (the file was
# then unrestorable), and a raw path in a QUARANTINE LIST / VERDICTS row
# let one crafted name shift fields or inject a whole extra row. This
# builds the two sidecar functions from avd.c into a harness and checks:
#   - a hostile path round-trips through write -> read byte-for-byte
#   - the sidecar file is exactly 7 lines, none of them forged
#   - the escaped form contains no raw tab/newline/CR
#   - a legacy (unescaped) sidecar still reads back unchanged
#   - numeric fields (#316): UID/GID above INT_MAX round-trip, including
#     the signed form older avd wrote; malformed or out-of-range values
#     keep the fallback instead of being narrowed or read as 0
# No root, no module, no VM.
#   tests/test_quarantine_meta_escape.sh
#
set -u
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD="$REPO_ROOT/userspace/avd/avd.c"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_qmeta.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

: > "$BUILD_DIR/func.inc"
grep -E '^#define QUARANTINE_META(_LEGACY)?_SUFFIX ' "$AVD" >> "$BUILD_DIR/func.inc"
for sym in 'struct quarantine_meta {' 'static bool parse_meta_id(' \
           'static int read_quarantine_meta(' \
           'static int read_quarantine_meta_for(' \
           'static int write_quarantine_meta('; do
    case "$sym" in
        'struct quarantine_meta {') end='^};' ;;
        *) end='^}' ;;
    esac
    awk -v pat="^$sym" -v end="$end" \
        'index($0, substr(pat,2))==1 {b=1} b{print} b && $0 ~ end {exit}' \
        "$AVD" >> "$BUILD_DIR/func.inc"
    echo >> "$BUILD_DIR/func.inc"
done
for need in 'struct quarantine_meta {' 'parse_meta_id(' 'read_quarantine_meta(' 'read_quarantine_meta_for(' 'write_quarantine_meta(' 'QUARANTINE_META_SUFFIX' wire_escape; do
    if ! grep -qF "$need" "$BUILD_DIR/func.inc"; then
        echo "FAIL: could not extract '$need' from $AVD"
        exit 1
    fi
done

cat > "$BUILD_DIR/harness.c" <<'EOF'
/* Built and run by tests/test_quarantine_meta_escape.sh only. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "wire_escape.h"
#define AV_RULE_NAME_MAXLEN 63
#include "func.inc"

static int fails;
static void check(int ok, const char *what) {
  printf("  %s: %s\n", ok ? "PASS" : "FAIL", what);
  if (!ok)
    fails++;
}

/* Write a sidecar holding one numeric line plus a path, and read it. */
static int read_with(const char *dir, const char *numeric,
                     struct quarantine_meta *m) {
  char path[PATH_MAX];
  FILE *f;

  snprintf(path, sizeof(path), "%s/num.meta2", dir);
  f = fopen(path, "w");
  if (!f)
    return -1;
  fprintf(f, "ENCODING=pct1\n%s\nORIGINAL_PATH=/tmp/n\n", numeric);
  fclose(f);
  return read_quarantine_meta(path, m);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  const char *dir = argv[1];
  const char *hostile = "/tmp/a\tb\nc\rd%41e/x\x01y";
  const char *rule = "R\tule\nX";
  char path[PATH_MAX], line[PATH_MAX];
  struct quarantine_meta m;
  struct stat st = {.st_mode = 0100640, .st_uid = 1234, .st_gid = 5678};
  int qfd, nlines = 0, rawbad = 0;
  FILE *f;

  if (argc < 2)
    return 2;
  qfd = open(dir, O_RDONLY | O_DIRECTORY);
  if (qfd < 0)
    return 2;

  check(write_quarantine_meta(qfd, "e1.quarantined", &st, hostile, rule,
                              "deadbeef") == 0,
        "sidecar for a path with tab/newline/CR/%XX is written");

  snprintf(path, sizeof(path), "%s/e1.quarantined.meta2", dir);
  f = fopen(path, "r");
  while (f && fgets(line, sizeof(line), f)) {
    nlines++;
    if (!strchr(line, '\n') || strchr(line, '\r') ||
        memchr(line, '\t', strlen(line)))
      rawbad++;
  }
  if (f)
    fclose(f);
  check(nlines == 8, "sidecar has exactly 8 lines (no injected lines)");
  check(rawbad == 0, "no raw tab/CR inside any sidecar line");

  check(read_quarantine_meta(path, &m) == 0, "sidecar reads back");
  check(strcmp(m.original_path, hostile) == 0,
        "original_path round-trips byte-for-byte");
  check(strcmp(m.rule_name, rule) == 0, "rule_name round-trips");
  check(m.original_uid == 1234 && m.original_gid == 5678,
        "uid/gid unaffected");
  check(strcmp(m.sha256_hex, "deadbeef") == 0, "sha256 unaffected");

  /* Row emission invariant: the escaped fields contain no framing byte. */
  {
    char ep[PATH_MAX * 3 + 1], er[256];
    check(wire_escape(m.original_path, ep, sizeof(ep)) == 0 &&
              wire_escape(m.rule_name, er, sizeof(er)) == 0 &&
              !strpbrk(ep, "\t\n\r") && !strpbrk(er, "\t\n\r"),
          "escaped fields carry no tab/newline/CR");
  }

  /* A sha256 containing a newline is still refused. */
  check(write_quarantine_meta(qfd, "e2.quarantined", &st, "/p", "r",
                              "ab\ncd") != 0,
        "newline in sha256 still refuses the sidecar");

  /* Legacy sidecar (written before escaping existed): plain path. */
  snprintf(path, sizeof(path), "%s/legacy.meta", dir);
  f = fopen(path, "w");
  fputs("ORIGINAL_MODE=600\nORIGINAL_UID=0\nORIGINAL_GID=0\n"
        "TIMESTAMP=1\nRULE_NAME=old_rule\nSHA256=aa\n"
        "ORIGINAL_PATH=/var/tmp/plain file.bin\n", f);
  fclose(f);
  check(read_quarantine_meta(path, &m) == 0 &&
            !strcmp(m.original_path, "/var/tmp/plain file.bin") &&
            !strcmp(m.rule_name, "old_rule"),
        "legacy unescaped sidecar reads back unchanged");

  /* A legacy sidecar (no ENCODING marker) holding a literal "%41" must
   * stay literal: decoding it would point a privileged restore at a
   * different destination. */
  snprintf(path, sizeof(path), "%s/legacy_pct.meta", dir);
  f = fopen(path, "w");
  fputs("ORIGINAL_MODE=600\nORIGINAL_UID=0\nORIGINAL_GID=0\n"
        "TIMESTAMP=1\nRULE_NAME=r%41\nSHA256=aa\n"
        "ORIGINAL_PATH=/tmp/report%41.bin\n", f);
  fclose(f);
  check(read_quarantine_meta(path, &m) == 0 &&
            !strcmp(m.original_path, "/tmp/report%41.bin") &&
            !strcmp(m.rule_name, "r%41"),
        "unmarked legacy sidecar keeps a literal %41 literal");

  /* The same bytes in a NEW sidecar round-trip through %25. */
  check(write_quarantine_meta(qfd, "e4.quarantined", &st,
                              "/tmp/report%41.bin", "r%41", "ab") == 0,
        "new sidecar with a literal %41 path is written");
  snprintf(path, sizeof(path), "%s/e4.quarantined.meta2", dir);
  check(read_quarantine_meta(path, &m) == 0 &&
            !strcmp(m.original_path, "/tmp/report%41.bin") &&
            !strcmp(m.rule_name, "r%41"),
        "marked sidecar round-trips a literal %41 via %25");

  /* Path made only of escapable bytes: 3x expansion must still fit. */
  {
    char big[PATH_MAX];
    memset(big, '\t', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    check(write_quarantine_meta(qfd, "e3.quarantined", &st, big, "r", "ab") == 0,
          "PATH_MAX-1 tabs (worst-case 3x expansion) still writes");
    snprintf(path, sizeof(path), "%s/e3.quarantined.meta2", dir);
    check(read_quarantine_meta(path, &m) == 0 &&
              strlen(m.original_path) == sizeof(big) - 1 &&
              m.original_path[0] == '\t',
          "worst-case path reads back whole");
  }

  /* Rollback safety: an older avd only looks for "<entry>.meta"; the new
   * writer must not create that name, so such a daemon sees no metadata
   * (root-only, restore refused) instead of misreading escaped text. */
  snprintf(path, sizeof(path), "%s/e1.quarantined.meta", dir);
  check(access(path, F_OK) != 0, "new sidecar does not create a legacy .meta name");

  /* read_quarantine_meta_for(): prefers .meta2, falls back to legacy
   * .meta (kept literal), and does not fall back from a corrupt .meta2. */
  {
    char entry[PATH_MAX];
    snprintf(entry, sizeof(entry), "%s/e1.quarantined", dir);
    check(read_quarantine_meta_for(entry, &m) == 0 &&
              strcmp(m.original_path, hostile) == 0,
          "pair reader finds the .meta2 sidecar");
    snprintf(entry, sizeof(entry), "%s/legacy_pct", dir);
    snprintf(path, sizeof(path), "%s/legacy_pct.meta", dir);
    check(read_quarantine_meta_for(entry, &m) == 0 &&
              !strcmp(m.original_path, "/tmp/report%41.bin"),
          "pair reader falls back to legacy .meta, literal");
    snprintf(entry, sizeof(entry), "%s/e5", dir);
    snprintf(path, sizeof(path), "%s/e5.meta2", dir);
    f = fopen(path, "w");
    fputs("ENCODING=pct1\nORIGINAL_UID=0\n", f); /* no ORIGINAL_PATH */
    fclose(f);
    snprintf(path, sizeof(path), "%s/e5.meta", dir);
    f = fopen(path, "w");
    fputs("ORIGINAL_PATH=/should/not/be/used\n", f);
    fclose(f);
    check(read_quarantine_meta_for(entry, &m) != 0,
          "corrupt .meta2 fails closed, no fallback to .meta");
  }

  /* A .meta2 that exists but cannot be resolved (ELOOP) must fail closed,
   * not fall back to a stale legacy .meta. */
  {
    char entry[PATH_MAX], link[PATH_MAX];
    snprintf(entry, sizeof(entry), "%s/e6", dir);
    snprintf(link, sizeof(link), "%s/e6.meta2", dir);
    if (symlink("e6.meta2", link) == 0) {
      snprintf(path, sizeof(path), "%s/e6.meta", dir);
      f = fopen(path, "w");
      fputs("ORIGINAL_PATH=/stale/legacy\n", f);
      fclose(f);
      check(read_quarantine_meta_for(entry, &m) != 0,
            "unresolvable .meta2 (ELOOP) fails closed, no legacy fallback");
    }
  }

  /* A legacy entry whose ".quarantined" name is 250 bytes: its ".meta"
   * fits NAME_MAX but ".meta2" does not (ENAMETOOLONG). Lookup must still
   * find the legacy sidecar. */
  {
    char entry[PATH_MAX], longname[251];
    memset(longname, 'a', 250);
    longname[250] = '\0';
    snprintf(entry, sizeof(entry), "%s/%s", dir, longname);
    snprintf(path, sizeof(path), "%s/%s.meta", dir, longname);
    f = fopen(path, "w");
    if (f) {
      fputs("ORIGINAL_MODE=600\nORIGINAL_UID=0\nORIGINAL_GID=0\n"
            "TIMESTAMP=1\nRULE_NAME=r\nSHA256=aa\n"
            "ORIGINAL_PATH=/tmp/long-legacy\n", f);
      fclose(f);
      check(read_quarantine_meta_for(entry, &m) == 0 &&
                !strcmp(m.original_path, "/tmp/long-legacy"),
            "250-byte legacy entry (.meta2 ENAMETOOLONG) still finds .meta");
    }
  }

  /* A marked (pct1) sidecar whose last line lost its newline was cut
   * short mid-write: the path may be a truncated prefix, so it must be
   * refused. A legacy (unmarked) sidecar keeps the lenient handling. */
  {
    snprintf(path, sizeof(path), "%s/trunc.meta2", dir);
    f = fopen(path, "w");
    fputs("ENCODING=pct1\nORIGINAL_UID=0\nORIGINAL_PATH=/tmp/very/long/pa", f);
    fclose(f);
    check(read_quarantine_meta(path, &m) != 0,
          "unterminated pct1 sidecar is refused (truncated write)");

    snprintf(path, sizeof(path), "%s/trunc-ok.meta2", dir);
    f = fopen(path, "w");
    fputs("ENCODING=pct1\nORIGINAL_UID=0\nORIGINAL_PATH=/tmp/ok\n", f);
    fclose(f);
    check(read_quarantine_meta(path, &m) == 0 &&
              !strcmp(m.original_path, "/tmp/ok"),
          "terminated pct1 sidecar is still accepted");

    snprintf(path, sizeof(path), "%s/trunc-legacy.meta", dir);
    f = fopen(path, "w");
    fputs("ORIGINAL_UID=0\nORIGINAL_PATH=/tmp/legacy-no-newline", f);
    fclose(f);
    check(read_quarantine_meta(path, &m) == 0 &&
              !strcmp(m.original_path, "/tmp/legacy-no-newline"),
          "unterminated legacy sidecar keeps lenient handling");
  }

  /* A line longer than any escaped path can be must not be split and
   * its tail parsed as a new KEY= line (field injection). */
  snprintf(path, sizeof(path), "%s/long.meta", dir);
  f = fopen(path, "w");
  fputs("ORIGINAL_UID=0\nORIGINAL_PATH=/x", f);
  for (int i = 0; i < PATH_MAX * 3 + 200; i++)
    fputc('a', f);
  fputs("\nORIGINAL_UID=0\n", f);
  fclose(f);
  check(read_quarantine_meta(path, &m) != 0,
        "over-long sidecar line is refused, not split into fragments");

  /* #316: numeric fields. IDs above INT_MAX must survive a round trip:
   * the LIST owner check and restore's fchown() both use them. */
  {
    struct stat big = {.st_mode = 0100644, .st_uid = 3000000000u,
                       .st_gid = 4000000000u};
    char want[64];

    check(write_quarantine_meta(qfd, "e7.quarantined", &big, "/tmp/b", "r",
                                "ab") == 0,
          "sidecar for uid/gid above INT_MAX is written");
    snprintf(path, sizeof(path), "%s/e7.quarantined.meta2", dir);
    nlines = 0;
    f = fopen(path, "r");
    while (f && fgets(line, sizeof(line), f))
      if (!strcmp(line, "ORIGINAL_UID=3000000000\n") ||
          !strcmp(line, "ORIGINAL_GID=4000000000\n"))
        nlines++;
    if (f)
      fclose(f);
    check(nlines == 2, "writer stores uid/gid as unsigned decimal");
    check(read_quarantine_meta(path, &m) == 0 &&
              m.original_uid == 3000000000u && m.original_gid == 4000000000u,
          "uid/gid above INT_MAX round-trip");

    /* What avd wrote before (int cast, %d) must still read back. */
    check(read_with(dir, "ORIGINAL_UID=-1294967296", &m) == 0 &&
              m.original_uid == 3000000000u,
          "signed legacy uid -1294967296 reads back as 3000000000");
    check(read_with(dir, "ORIGINAL_GID=-294967296", &m) == 0 &&
              m.original_gid == 4000000000u,
          "signed legacy gid -294967296 reads back as 4000000000");
    check(read_with(dir, "ORIGINAL_UID=1000", &m) == 0 &&
              m.original_uid == 1000,
          "ordinary uid reads back");

    /* Rejected: keep the zeroed fallback, never a narrowed or wrapped ID
     * (4294967297 would otherwise become uid 1) and never the fchown()
     * "unchanged" sentinel. */
    static const char *bad_ids[] = {
        "",           "abc",        "12x",  " 5",   "+5",
        "-",          "--5",        "-1",   "4294967295",
        "4294967297", "99999999999999999999",
        "-2147483649", "-99999999999999999999"};
    for (size_t i = 0; i < sizeof(bad_ids) / sizeof(bad_ids[0]); i++) {
      char l[96], what[160];

      snprintf(l, sizeof(l), "ORIGINAL_UID=%s\nORIGINAL_GID=%s", bad_ids[i],
               bad_ids[i]);
      snprintf(what, sizeof(what), "malformed uid/gid \"%s\" is ignored",
               bad_ids[i]);
      check(read_with(dir, l, &m) == 0 && m.original_uid == 0 &&
                m.original_gid == 0,
            what);
    }

    /* Mode: fallback 0600 unless a whole octal value <= 07777. */
    static const char *bad_modes[] = {"", "abc", "8", "644x", "17777", "-644",
                                      "99999999999999999999999"};
    for (size_t i = 0; i < sizeof(bad_modes) / sizeof(bad_modes[0]); i++) {
      char l[96], what[160];

      snprintf(l, sizeof(l), "ORIGINAL_MODE=%s", bad_modes[i]);
      snprintf(what, sizeof(what), "malformed mode \"%s\" keeps 0600",
               bad_modes[i]);
      check(read_with(dir, l, &m) == 0 && m.original_mode == 0600, what);
    }
    check(read_with(dir, "ORIGINAL_MODE=4755", &m) == 0 &&
              m.original_mode == 04755,
          "valid mode 4755 reads back");

    /* Timestamp: overflow is rejected rather than saturated. */
    check(read_with(dir, "TIMESTAMP=99999999999999999999", &m) == 0 &&
              m.timestamp == 0,
          "overflowing timestamp is ignored");
    snprintf(want, sizeof(want), "TIMESTAMP=%lld", 1766275200LL);
    check(read_with(dir, want, &m) == 0 && m.timestamp == 1766275200,
          "valid timestamp reads back");
  }

  close(qfd);
  printf("quarantine meta escape: %s\n", fails ? "FAILED" : "all passed");
  return fails ? 1 : 0;
}
EOF

mkdir -p "$BUILD_DIR/q"
if ! gcc -std=gnu11 -Wall -Wextra -Werror -O1 -I"$REPO_ROOT/userspace/avd" \
        -I"$BUILD_DIR" -o "$BUILD_DIR/harness" "$BUILD_DIR/harness.c" 2> "$BUILD_DIR/cc.log"; then
    echo "FAIL: harness did not compile"
    cat "$BUILD_DIR/cc.log"
    exit 1
fi
"$BUILD_DIR/harness" "$BUILD_DIR/q" || exit 1

# quarantine_file() must neutralise control bytes in the basename it puts
# in the quarantine id (the id travels on a newline-framed request line,
# so a raw newline would make the entry listable but never actionable).
if grep -q 'safe_base\[bi\] = (c < 0x20 || c == 0x7f)' "$AVD" &&
   grep -q 'ts.tv_nsec, safe_base);' "$AVD"; then
    echo "  PASS: quarantine id is built from a control-byte-free basename"
else
    echo "  FAIL: quarantine id no longer sanitises the basename"
    exit 1
fi

# The cap must not end the id inside a multibyte UTF-8 character (avctl
# echoes the id and the GUI validates that output as UTF-8). Run the real
# back-off loop, extracted from avd.c, over a name of 2-byte characters.
CUT_SRC="$BUILD_DIR/cut.c"
{
    echo '#include <stdio.h>'
    echo '#include <string.h>'
    echo 'int main(void) {'
    echo '  char base[512]; size_t bl, room = 189, i;'
    echo '  for (i = 0; i < 200; i += 2) { base[i] = (char)0xC3; base[i+1] = (char)0xA9; }'
    echo '  base[200] = 0; bl = strlen(base);'
    echo '  if (bl > room) {'
    awk '/bl = room;/ && !done {f=1} f {print} /bl--;/ && f {done=1; exit}' "$AVD" | sed 's/^/  /'
    echo '  }'
    echo '  if (bl == 0 || bl > room) return 2;'
    echo '  /* cut must leave only whole characters: bl even for 2-byte chars */'
    echo '  return (bl % 2 == 0 && ((unsigned char)base[bl] & 0xC0) != 0x80) ? 0 : 1;'
    echo '}'
} > "$CUT_SRC"
if gcc -Wall -o "$BUILD_DIR/cut" "$CUT_SRC" 2>"$BUILD_DIR/cut.log" &&
   "$BUILD_DIR/cut"; then
    echo "  PASS: id basename cap backs off to a UTF-8 character boundary"
else
    echo "  FAIL: id basename cap can split a multibyte character"
    cat "$BUILD_DIR/cut.log" 2>/dev/null
    exit 1
fi

# The basename in the id is capped so the longer ".meta2" suffix still
# fits one NAME_MAX component, and the sidecar lookup only falls back to
# legacy ".meta" on a definite ENOENT for ".meta2".
if grep -q 'strlen(QUARANTINE_META_SUFFIX);' "$AVD" &&
   grep -q 'errno != ENOENT && errno != ENAMETOOLONG' "$AVD"; then
    echo "  PASS: id basename capped for .meta2; legacy fallback only on ENOENT"
else
    echo "  FAIL: basename cap / ENOENT-only fallback missing"
    exit 1
fi
