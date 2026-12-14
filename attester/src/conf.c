/*
 * conf.c — /etc/rats-attester.conf の解析。doc/design/05_challenge_response.md §3.3
 * rats-attester.confの形式: key = value。'#' 以降はコメント。前後の空白は無視する。
 * 未知の key と、値の形式の誤り（ak-handle が 16 進数でない、nonce-max が TPM2B_DATA を超えるなど）はエラーにする。
 */
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <tss2/tss2_tpm2_types.h>

#include "conf.h"
#include "err.h"

/* TPM2B_DATA.buffer に収まる nonce の上限（64 バイト） */
#define NONCE_LIMIT sizeof(((TPM2B_DATA *)0)->buffer)

/* 永続ハンドルの範囲（TPM 2.0 Library Part 2 §7.4 TPM_HT_PERSISTENT） */
#define PERSISTENT_FIRST 0x81000000u
#define PERSISTENT_LAST  0x81FFFFFFu

/* 設定ファイルに書かれていない key の既定値（rats-attester.conf のサンプルと同じ値）。
 * rats_conf_load() は、ファイルにある key だけをこの上に上書きする */
void
rats_conf_defaults(struct rats_conf *c)
{
    memset(c, 0, sizeof *c);
    c->tcti = strdup("device:/dev/tpmrm0");
    c->tpm_name = strdup("tpm0");
    c->certificate_name = strdup("ak-cert-0");
    c->ak_handle = 0x81010002;
    c->hardware_based = 0;
    c->nonce_min = 16;
    c->nonce_max = 64;
    c->quote_retry = 3;
}

static char *
trim(char *s)
{
    char *end;

    while (isspace((unsigned char)*s)) {
        s++;
    }
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) {
        *--end = '\0';
    }
    return s;
}

static int
set_str(char **dst, const char *val, char *why, size_t whylen)
{
    char *dup = strdup(val);

    if (!dup) {
        return rats_fail(why, whylen, -1, "out of memory");
    }
    free(*dst);
    *dst = dup;
    return 0;
}

/* 符号なしの数を読む。base は 10 か 16（16 のときは "0x" で始まること）。全体が数字で、max 以下でなければ失敗 */
static int
parse_num(const char *val, int base, unsigned long max, unsigned long *out)
{
    char *end = NULL;

    errno = 0;
    *out = strtoul(val, &end, base);
    if (errno || (end == val) || *end || (*out > max) || ((base == 16) && strncmp(val, "0x", 2))) {
        return -1;
    }
    return 0;
}

static int
parse_bool(const char *val, int *out)
{
    if (!strcmp(val, "true") || !strcmp(val, "yes") || !strcmp(val, "1")) {
        *out = 1;
    } else if (!strcmp(val, "false") || !strcmp(val, "no") || !strcmp(val, "0")) {
        *out = 0;
    } else {
        return -1;
    }
    return 0;
}

/* 1 つの key = value を c に入れる。0 で成功、-1 で失敗（why に理由: 未知の key、値の形式の誤り、メモリ不足） */
static int
set_key(struct rats_conf *c, const char *key, const char *val, char *why, size_t whylen)
{
    unsigned long ul = 0;
    int bad;   /* 値の形式が誤っていれば 0 以外 */

    if (!strcmp(key, "tcti")) {
        return set_str(&c->tcti, val, why, whylen);
    } else if (!strcmp(key, "tpm-name")) {
        return set_str(&c->tpm_name, val, why, whylen);
    } else if (!strcmp(key, "certificate-name")) {
        return set_str(&c->certificate_name, val, why, whylen);
    } else if (!strcmp(key, "hardware-based")) {
        bad = parse_bool(val, &c->hardware_based);
    } else if (!strcmp(key, "ak-handle")) {
        bad = parse_num(val, 16, 0xFFFFFFFFul, &ul);
        c->ak_handle = (uint32_t)ul;
    } else if (!strcmp(key, "nonce-min")) {
        bad = parse_num(val, 10, ULONG_MAX, &ul);
        c->nonce_min = ul;
    } else if (!strcmp(key, "nonce-max")) {
        bad = parse_num(val, 10, ULONG_MAX, &ul);
        c->nonce_max = ul;
    } else if (!strcmp(key, "quote-retry")) {
        bad = parse_num(val, 10, 100, &ul);
        c->quote_retry = (unsigned)ul;
    } else {
        return rats_fail(why, whylen, -1, "unknown key \"%s\"", key);
    }
    if (bad) {
        return rats_fail(why, whylen, -1, "invalid value \"%s\" for %s", val, key);
    }
    return 0;
}

/* 全体の整合性（ファイルに無い項目は既定値のまま検査される） */
static int
validate(const struct rats_conf *c, char *errmsg, size_t errlen)
{
    if (!c->tcti || !*c->tcti) {
        return rats_fail(errmsg, errlen, -1, "tcti must not be empty");
    }
    if (!c->tpm_name || !*c->tpm_name || !c->certificate_name || !*c->certificate_name) {
        return rats_fail(errmsg, errlen, -1, "tpm-name and certificate-name must not be empty");
    }
    if ((c->ak_handle < PERSISTENT_FIRST) || (c->ak_handle > PERSISTENT_LAST)) {
        return rats_fail(errmsg, errlen, -1, "ak-handle 0x%08x is not a persistent handle (0x%08x..0x%08x)", c->ak_handle,
                PERSISTENT_FIRST, PERSISTENT_LAST);
    }
    if ((c->nonce_min < 1) || (c->nonce_max > NONCE_LIMIT) || (c->nonce_min > c->nonce_max)) {
        return rats_fail(errmsg, errlen, -1, "nonce-min..nonce-max = %zu..%zu is not within 1..%zu", c->nonce_min,
                c->nonce_max, (size_t)NONCE_LIMIT);
    }
    return 0;
}

/* 1 行を解析して c に入れる（line は書き換える）。空行とコメントだけの行は何もしない。
 * 0 で成功、-1 で失敗（why に理由。パスと行番号は呼び出し側が付ける） */
static int
parse_line(struct rats_conf *c, char *line, char *why, size_t whylen)
{
    char *s, *eq, *key, *val;

    if ((s = strchr(line, '#'))) {
        *s = '\0';
    }
    s = trim(line);
    if (!*s) {
        return 0;
    }
    eq = strchr(s, '=');
    if (!eq) {
        return rats_fail(why, whylen, -1, "expected \"key = value\"");
    }
    *eq = '\0';
    key = trim(s);
    val = trim(eq + 1);
    if (!*key || !*val) {
        return rats_fail(why, whylen, -1, "empty key or value");
    }
    return set_key(c, key, val, why, whylen);
}

/*/etc/rats-attester.confから内容を取得してrats_confの変数に値を入れる*/
int
rats_conf_load(struct rats_conf *c, const char *path, char *errmsg, size_t errlen)
{
    FILE *f;
    char line[512], why[2 * sizeof line];
    unsigned lineno = 0;
    int ret = 0;

    f = fopen(path, "r");
    if (!f) {
        return rats_fail(errmsg, errlen, -1, "%s: %s", path, strerror(errno));
    }

    while (!ret && fgets(line, sizeof line, f)) {
        lineno++;
        if (!strchr(line, '\n') && !feof(f)) {
            ret = rats_fail(why, sizeof why, -1, "line too long (max %zu)", sizeof line - 2);
        } else {
            ret = parse_line(c, line, why, sizeof why);
        }
        if (ret) {
            snprintf(errmsg, errlen, "%s:%u: %s", path, lineno, why);
        }
    }
    if (!ret && ferror(f)) {
        ret = rats_fail(errmsg, errlen, -1, "%s: read error: %s", path, strerror(errno));
    }
    if (!ret) {
        ret = validate(c, errmsg, errlen);
    }
    fclose(f);
    return ret;
}

void
rats_conf_free(struct rats_conf *c)
{
    if (!c) {
        return;
    }
    free(c->tcti);
    free(c->tpm_name);
    free(c->certificate_name);
    memset(c, 0, sizeof *c);
}
