#!/usr/bin/env bash
#
# tests/test_sliding_window.sh - userspace regression test for
# sliding_window_note() in av/behavior.c (#286).
#
# The kernel module cannot be built outside a kernel tree, so this
# extracts the function verbatim from av/behavior.c, stubs the few
# kernel helpers it uses and drives it with event traces. Needs only a
# C compiler; no root, no kernel headers.
set -uo pipefail
# shellcheck disable=SC1091 # sourced at runtime; lint it on its own
. "$(dirname "${BASH_SOURCE[0]}")/color.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${SW_SRC:-$ROOT/av/behavior.c}"
WORK="$(mktemp -d)" || exit 1
trap 'rm -rf "$WORK"' EXIT

awk '/^static unsigned int sliding_window_note\(/{p=1} p{print} p&&/^}/{exit}' \
  "$SRC" >"$WORK/fn.inc"
if ! [ -s "$WORK/fn.inc" ]; then
  echo "FAIL: could not extract sliding_window_note from $SRC"
  exit 1
fi

cat >"$WORK/t.c" <<'CEOF'
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
typedef uint64_t u64;
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define time_before(a, b) time_after(b, a)
/* HZ = 1000: one jiffy per millisecond. */
#define msecs_to_jiffies(x) ((unsigned long)(x))
#include "fn.inc"

#define W 2000
#define CAP 50
struct ring {
  u64 h[CAP];
  unsigned long t[CAP];
  unsigned int next, filled;
};
static unsigned int note(struct ring *r, u64 h, unsigned long t, bool refresh) {
  return sliding_window_note(h, t, W, r->h, r->t, CAP, &r->next, &r->filled,
                             refresh);
}
static int fails, runs;
static void check(const char *name, unsigned int got, unsigned int want) {
  runs++;
  if (got != want) {
    printf("FAIL: %s: got %u want %u\n", name, got, want);
    fails++;
  } else {
    printf("ok:   %s\n", name);
  }
}

int main(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  struct ring r;
  unsigned int i, v = 0;

  /* In order: 49 at t=0, the 50th at 1.9s reaches the threshold. */
  r = (struct ring){0};
  for (i = 1; i <= 49; i++) v = note(&r, i, 0, true);
  check("in-order 49 at t=0", v, 49);
  check("in-order completing event at 1.9s", note(&r, 100, 1900, true), 50);

  /* #286: a recreate seen at 2.1s is processed BEFORE the completing
   * event observed at 1.9s. Arrival order must not hide the burst. */
  r = (struct ring){0};
  for (i = 1; i <= 49; i++) note(&r, i, 0, true);
  note(&r, 200, 2100, true);
  check("#286 late completing event at 1.9s", note(&r, 100, 1900, true), 50);

  /* The late-arriving 2.1s event alone is not a burst: 49 at t=0 and
   * one at 2.1s never share a 2s window. */
  r = (struct ring){0};
  for (i = 1; i <= 49; i++) note(&r, i, 0, true);
  check("49 at t=0 plus one at 2.1s is not a burst",
        note(&r, 200, 2100, true), 1);

  /* Do not count the whole backlog as one burst: 25 at t=0, 25 at
   * t=3s, the late one at 1.5s sees at most 26 in any window. */
  r = (struct ring){0};
  for (i = 1; i <= 24; i++) note(&r, i, 0, true);
  for (i = 25; i <= 48; i++) note(&r, i, 3000, true);
  check("late event does not merge distant clusters",
        note(&r, 100, 1500, true), 25);

  /* Stale event, far older than the newest observation: ignored. */
  r = (struct ring){0};
  note(&r, 1, 10000, true);
  check("stale event is not counted", note(&r, 2, 0, true), 0);

  /* Repeats of the same hash are not double counted. */
  r = (struct ring){0};
  note(&r, 1, 0, true);
  check("repeat in window returns 0", note(&r, 1, 500, true), 0);
  check("different hash after repeat", note(&r, 2, 600, true), 2);

  /* refresh_on_repeat keeps an entry alive; without it, it expires. */
  r = (struct ring){0};
  note(&r, 1, 0, true);
  note(&r, 1, 1500, true);
  check("refreshed entry still counted at 3s", note(&r, 2, 3000, true), 2);
  r = (struct ring){0};
  note(&r, 1, 0, false);
  note(&r, 1, 1500, false);
  check("unrefreshed entry expired at 3s", note(&r, 2, 3000, false), 1);

  /* CodeRabbit on #307: A at 100 and 2201 hold two slots; a delayed A at
   * 2000 refreshes the older into the newer's window. Still one identity:
   * with 48 others at 2201 the distinct count is 49, not 50. */
  r = (struct ring){0};
  note(&r, 1, 100, true);
  note(&r, 1, 2201, true);
  note(&r, 1, 2000, true);
  for (i = 2; i <= 48; i++) note(&r, i, 2201, true);
  check("duplicate identity slots counted once", note(&r, 49, 2201, true), 49);

  /* Ring wrap with a full window of live entries stays bounded. */
  r = (struct ring){0};
  for (i = 1; i <= CAP; i++) v = note(&r, i, i, true);
  check("full ring in-order", v, CAP);

  /* A later candidate window is the densest one: 49 identities at
   * t=1900, then a late distinct one at t=0 (window ending at 1900
   * holds all 50; the window ending at 0 holds only itself). */
  r = (struct ring){0};
  for (i = 1; i <= 49; i++) note(&r, i, 1900, true);
  check("later candidate window provides the maximum",
        note(&r, 100, 0, true), 50);

  /* Eviction must skip a live entry at the cursor when an expired slot
   * exists: id 1 is live at t=1000, the rest expired at t=0. */
  r = (struct ring){0};
  note(&r, 1, 1000, true);
  for (i = 2; i <= CAP; i++) note(&r, i, 0, true);
  note(&r, 51, 2100, true);
  check("live cursor entry survives eviction", note(&r, 1, 2200, true), 0);

  printf("%d checks, %d failed\n", runs, fails);
  return fails != 0;
}
CEOF

cc -std=gnu11 -Wall -Wextra -I"$WORK" -o "$WORK/t" "$WORK/t.c" || {
  echo "FAIL: compile"
  exit 1
}
"$WORK/t"
