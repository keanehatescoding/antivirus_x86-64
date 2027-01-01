#define _GNU_SOURCE
#define main avd_real_main
#include "userspace/avd/avd.c"
#undef main

#include <sys/stat.h>
#include <unistd.h>

static int write_text(const char *path, const char *s)
{
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fputs(s, f);
    fclose(f);
    return 0;
}

int main(void)
{
    char dir[] = "/tmp/avd_rules_test.XXXXXX";
    char good1[PATH_MAX];
    char good2[PATH_MAX];
    char bad[PATH_MAX];
    char dup[PATH_MAX];

    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 2;
    }

    snprintf(good1, sizeof(good1), "%s/good1.yar", dir);
    snprintf(good2, sizeof(good2), "%s/good2.yar", dir);
    snprintf(bad, sizeof(bad), "%s/bad.yar", dir);

    if (write_text(good1,
                   "rule good_one { strings: $a = \"GOOD_ONE\" condition: $a }\n") != 0)
        return 2;
    if (write_text(bad, "rule broken { strings: $a = \"x\" condition: \n") != 0)
        return 2;
    if (write_text(good2,
                   "rule good_two { strings: $b = \"GOOD_TWO\" condition: $b }\n") != 0)
        return 2;

    if (load_rules(dir) != 0) {
        fprintf(stderr, "FAIL: load_rules returned error\n");
        return 1;
    }
    if (!compiled_rules) {
        fprintf(stderr, "FAIL: compiled_rules is NULL\n");
        return 1;
    }
    yr_rules_destroy(compiled_rules);
    compiled_rules = NULL;
    yr_finalize();

    /* Duplicate rule name case (issue #353 mentions this too). */
    unlink(good1);
    unlink(good2);
    unlink(bad);
    snprintf(good1, sizeof(good1), "%s/a.yar", dir);
    snprintf(dup, sizeof(dup), "%s/b.yar", dir);
    if (write_text(good1,
                   "rule same_name { strings: $a = \"AAA\" condition: $a }\n") != 0)
        return 2;
    if (write_text(dup,
                   "rule same_name { strings: $b = \"BBB\" condition: $b }\n") != 0)
        return 2;

    if (load_rules(dir) != 0) {
        fprintf(stderr, "FAIL: load_rules returned error on duplicate-name case\n");
        return 1;
    }
    if (!compiled_rules) {
        fprintf(stderr, "FAIL: compiled_rules is NULL on duplicate-name case\n");
        return 1;
    }
    yr_rules_destroy(compiled_rules);
    compiled_rules = NULL;
    yr_finalize();

    /* Broken-only case. */
    unlink(good1);
    unlink(dup);
    snprintf(bad, sizeof(bad), "%s/onlybad.yar", dir);
    if (write_text(bad, "this is not yara\n") != 0)
        return 2;
    if (load_rules(dir) != 0) {
        fprintf(stderr, "FAIL: load_rules returned error on broken-only case\n");
        return 1;
    }
    if (!compiled_rules) {
        fprintf(stderr, "FAIL: compiled_rules is NULL on broken-only case\n");
        return 1;
    }
    yr_rules_destroy(compiled_rules);
    compiled_rules = NULL;
    yr_finalize();

    unlink(bad);
    rmdir(dir);

    printf("OK\n");
    return 0;
}
