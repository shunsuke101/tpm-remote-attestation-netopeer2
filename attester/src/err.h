/*
 * err.h — エラーメッセージを書いて、渡された戻り値をそのまま返す補助関数。
 *
 * 失敗の理由は、呼び出し側が用意したバッファ（err、長さ errlen）に書く。この関数を使うと、1 文で抜けられる。
 *
 *     return rats_fail(err, errlen, SR_ERR_INVAL_ARG, "PCR %lu is not in tpm20-pcr-bank", idx);
 *
 * conf.c と tpm.c は sysrepo に依存しないので、attester.h ではなくこのヘッダに置く。
 */
#ifndef RATS_ERR_H
#define RATS_ERR_H

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>

/* format 属性を付けて、書式と引数の食い違いをコンパイラに検査させる（snprintf を直接呼ぶのと同じ検査） */
static inline int rats_fail(char *err, size_t errlen, int rc, const char *fmt, ...) __attribute__((format(printf, 4, 5)));

static inline int
rats_fail(char *err, size_t errlen, int rc, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
    return rc;
}

#endif /* RATS_ERR_H */
