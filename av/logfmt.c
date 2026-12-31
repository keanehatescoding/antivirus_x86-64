/*
 * logfmt.c - escaping for untrusted strings in quoted log fields.
 *
 * Why not printk's %*pE: with its default flags (ESCAPE_ANY_NP) every
 * printable byte passes through untouched before any escape class is
 * consulted, and '"' is printable - so a filename containing
 * `" reason="trusted` closes the quoted path field early and forges
 * the fields after it. No %pE flag combination escapes '"' while
 * leaving other printable bytes readable; the kernel's own fix for
 * that (string_escape_mem()'s ESCAPE_APPEND) only exists from 5.13,
 * and this module targets 5.7+.
 *
 * Output: bytes that are isprint() pass through (same set %pE leaves
 * alone, so ordinary paths render identically), except '"' and '\\',
 * which become \" and \\ - escaping the backslash too keeps the
 * encoding unambiguous, so a literal `\042` in a filename can't pass
 * itself off as an escaped byte. Everything else (newlines, other
 * control bytes, non-printable high bytes) becomes a 3-digit \ooo
 * octal escape, which also keeps a record on one dmesg line.
 */

#include <linux/ctype.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "logfmt.h"

/* printk cuts a record off at 1024 bytes. The fields after a long path
 * (reason=, pid=) are then lost, and so is the newline, without which the
 * record stays unreadable until the next one is logged. With these limits on
 * the escaped form, two paths, a reason and the fixed text of any of our lines
 * fit in one record. */
#define AV_LOG_PATH_HEAD 100
#define AV_LOG_PATH_TAIL 196

static size_t escaped_len(unsigned char c) {
  if (c == '"' || c == '\\')
    return 2;
  return isprint(c) ? 1 : 4;
}

/* Writes the escaped form of the @n bytes at @s to @p; returns its end. */
static char *put_escaped(char *p, const char *s, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];

    if (c == '"' || c == '\\') {
      *p++ = '\\';
      *p++ = c;
    } else if (isprint(c)) {
      *p++ = c;
    } else {
      *p++ = '\\';
      *p++ = '0' + ((c >> 6) & 7);
      *p++ = '0' + ((c >> 3) & 7);
      *p++ = '0' + (c & 7);
    }
  }
  return p;
}

char *av_log_escape(const char *s, gfp_t gfp) {
  size_t n = strlen(s), head = n, tail = n;
  size_t i, len = 0;
  char *out, *p;

  /* Two passes (size, then fill) so a typical path costs a small
   * allocation. */
  for (i = 0; i < n; i++)
    len += escaped_len((unsigned char)s[i]);

  /* Too long: keep s[0..head) and s[tail..n). */
  if (len > AV_LOG_PATH_HEAD + AV_LOG_PATH_TAIL + 4) {
    size_t l;

    for (head = 0, l = 0; ; head++) {
      l += escaped_len((unsigned char)s[head]);
      if (l > AV_LOG_PATH_HEAD)
        break;
    }
    for (l = 0; ; tail--) {
      l += escaped_len((unsigned char)s[tail - 1]);
      if (l > AV_LOG_PATH_TAIL)
        break;
    }
    len = AV_LOG_PATH_HEAD + AV_LOG_PATH_TAIL + 4;
  }

  out = kmalloc(len + 1, gfp);
  if (!out)
    return NULL;

  p = put_escaped(out, s, head);
  if (head < n) {
    memcpy(p, "\\...", 4);
    p = put_escaped(p + 4, s + tail, n - tail);
  }
  *p = '\0';
  return out;
}
