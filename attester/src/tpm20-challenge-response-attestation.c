/*
 * tpm20-challenge-response-attestation.c — RPC /ietf-tpm-remote-attestation:tpm20-challenge-response-attestation
 * doc/design/05_challenge_response.md §3.5（処理の手順 0〜10）、§3.6（エラーの返し方）
 *
 * input / output は RPC の要素自身（tpm20-challenge-response-attestation）。
 * ここに届く前に、sysrepo が NACM（exec）と入力の YANG 検証（tpm20-hash-algo の must、pcr の範囲 0..31）を済ませている
 * （doc/notes/rats-attesterd-rpc-flow-2026-10-08.md）。返した後、sysrepo が出力を検証する（certificate-name の leafref）。
 *
 * pcrDigest の再計算（SHA-256）と binary 値の base64 には libcrypto（OpenSSL）を使う。tpm2-tss 自身の依存でもある。
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/sysinfo.h>

#include <libyang/libyang.h>
#include <openssl/evp.h>
#include <sysrepo.h>
#include <tss2/tss2_mu.h>

#include "attester.h"

#define XPATH_NONCE     "tpm20-attestation-challenge/nonce-value"
#define XPATH_SELECTION "tpm20-attestation-challenge/tpm20-pcr-selection"

/* 手順 5〜7 の結果。pcrs が大きいので、構造体ごと heap に置く */
struct quote_result {
    TPM2B_ATTEST *quoted;           /* TPM2_Quote が返した TPM2B_ATTEST。Esys_Free で解放する */
    TPMT_SIGNATURE *sig;            /* その署名。Esys_Free で解放する */
    TPMS_ATTEST attest;             /* quoted を unmarshal したもの */
    struct rats_pcr_values pcrs;    /* TPM2_PCR_Read で読んだ PCR 値（selection の順） */
};

/* 手順 0: 監査ログ。netopeer2 は orig data に NETCONF のセッション ID（uint32）とユーザー名を入れる（Netopeer2/src/common.c） */
static void
audit_log(sr_session_ctx_t *session)
{
    const char *orig = sr_session_get_orig_name(session), *user = "?";
    const void *data = NULL;
    uint32_t size = 0, nc_sid = 0;

    if (!sr_session_get_orig_data(session, 0, &size, &data) && (size == sizeof nc_sid)) {
        memcpy(&nc_sid, data, sizeof nc_sid);
    }
    if (!sr_session_get_orig_data(session, 1, &size, &data) && size && (((const char *)data)[size - 1] == '\0')) {
        user = data;
    }
    SRPLG_LOG_INF(RATS_PLG_NAME, "tpm20-challenge-response-attestation from %s (NETCONF session %" PRIu32 ", user %s)",
            orig ? orig : "?", nc_sid, user);
}

/* 手順 2: nonce。libyang が base64 を復号済みなので、生のバイト列を取って TPM2B_DATA（Quote の qualifyingData）に入れる */
static int
get_nonce(const struct lyd_node *input, const struct rats_conf *conf, TPM2B_DATA *nonce, char *err, size_t errlen)
{
    struct lyd_node *node;
    struct lyd_value_binary *bin;
    size_t len;

    memset(nonce, 0, sizeof *nonce);
    if (lyd_find_path(input, XPATH_NONCE, 0, &node)) {
        return rats_fail(err, errlen, SR_ERR_INVAL_ARG, "nonce-value is missing");
    }
    LYD_VALUE_GET(&((struct lyd_node_term *)node)->value, bin);
    len = bin->size;

    /* RFC 9684 は長すぎる nonce を TPM が切り詰めるとしているが、Verifier が extraData と照合できなくなるので拒否する。
     * nonce_max は TPM2B_DATA に収まる値（conf.c の validate）。最後の条件は、それに頼らずに下の memcpy を守るためのもの */
    if ((len < conf->nonce_min) || (len > conf->nonce_max) || (len > sizeof nonce->buffer)) {
        return rats_fail(err, errlen, SR_ERR_INVAL_ARG, "nonce-value must be %zu..%zu bytes (got %zu)", conf->nonce_min,
                conf->nonce_max, len);
    }
    nonce->size = (UINT16)len;
    memcpy(nonce->buffer, bin->data, len);
    return SR_ERR_OK;
}

/*
 * bank（running の tpm20-pcr-bank の 1 つ）に設定された PCR を、すべて s に入れる。selection か pcr-index が省略されたときに使う。
 * s->sizeofSelect は設定済みであること。
 *
 * TPM に無い PCR（pcr_count 以上）が設定にあれば invalid-value にする。ただし調べるのは s->sizeofSelect バイトの範囲だけ。
 * PCR 数が 8 の倍数（24 など）のときは調べる範囲が無く、それより上の PCR は下の memcpy でコピーされないので、黙って除かれる
 */
static int
select_all_of_bank(const TPMS_PCR_SELECTION *bank, uint32_t pcr_count, TPMS_PCR_SELECTION *s, char *err, size_t errlen)
{
    unsigned idx;

    for (idx = pcr_count; idx < 8u * s->sizeofSelect && idx < TPM2_MAX_PCRS; idx++) {
        if (rats_pcr_isset(bank->pcrSelect, idx)) {
            return rats_fail(err, errlen, SR_ERR_INVAL_ARG,
                    "PCR %u (%s) in tpm20-pcr-bank is not implemented by the TPM (TPM2_PT_PCR_COUNT = %" PRIu32 ")",
                    idx, rats_identity_from_alg(bank->hash), pcr_count);
        }
    }
    memcpy(s->pcrSelect, bank->pcrSelect, s->sizeofSelect);
    return SR_ERR_OK;
}

/* 手順 3、4: tpm20-pcr-selection の 1 エントリを sel の末尾に足す。banks は running の tpm20-pcr-bank */
static int
add_selection_entry(const struct lyd_node *entry, const TPML_PCR_SELECTION *banks, uint32_t pcr_count,
        uint8_t sizeof_select, TPML_PCR_SELECTION *sel, char *err, size_t errlen)
{
    const struct lyd_node *child;
    struct lyd_node *node;
    const TPMS_PCR_SELECTION *bank;
    TPMS_PCR_SELECTION *s;
    TPM2_ALG_ID hash;
    const char *id;
    unsigned long idx;
    int have_index = 0, rc;

    if (sel->count >= TPM2_NUM_PCR_BANKS) {
        return rats_fail(err, errlen, SR_ERR_INVAL_ARG, "more than %d tpm20-pcr-selection entries", TPM2_NUM_PCR_BANKS);
    }

    /* tpm20-hash-algo が無ければ SHA-256（04 §6 の 6） */
    if (lyd_find_path(entry, "tpm20-hash-algo", 0, &node)) {
        hash = TPM2_ALG_SHA256;
    } else {
        hash = rats_alg_from_identity(lyd_get_value(node));
        if (hash == TPM2_ALG_NULL) {
            return rats_fail(err, errlen, SR_ERR_INVAL_ARG, "tpm20-hash-algo %s is not supported by this attester",
                    lyd_get_value(node));
        }
    }
    id = rats_identity_from_alg(hash);
    bank = rats_sel_find(banks, hash);
    if (!bank) {
        return rats_fail(err, errlen, SR_ERR_INVAL_ARG, "%s bank is not configured in tpm20-pcr-bank", id);
    }
    /* YANG の unique は tpm20-hash-algo を省略した項目には効かないので、ここで重複を弾く */
    if (rats_sel_find(sel, hash)) {
        return rats_fail(err, errlen, SR_ERR_INVAL_ARG, "%s bank is selected twice", id);
    }

    s = &sel->pcrSelections[sel->count];
    s->hash = hash;
    s->sizeofSelect = sizeof_select;
    for (child = lyd_child(entry); child; child = child->next) {
        if (strcmp(LYD_NAME(child), "pcr-index")) {
            continue;
        }
        have_index = 1;
        idx = strtoul(lyd_get_value(child), NULL, 10);   /* 型 pcr は 0..31 を YANG が保証している */
        if (idx >= pcr_count) {
            return rats_fail(err, errlen, SR_ERR_INVAL_ARG,
                    "PCR %lu is not implemented by the TPM (TPM2_PT_PCR_COUNT = %" PRIu32 ")", idx, pcr_count);
        }
        if (!rats_pcr_isset(bank->pcrSelect, idx)) {
            return rats_fail(err, errlen, SR_ERR_INVAL_ARG, "PCR %lu (%s) is not in tpm20-pcr-bank", idx, id);
        }
        rats_pcr_set(s->pcrSelect, idx);
    }
    if (!have_index) {
        /* エントリはあるが pcr-index が無い: その bank の設定済み PCR すべて */
        rc = select_all_of_bank(bank, pcr_count, s, err, errlen);
        if (rc) {
            return rc;
        }
    }
    if (!rats_sel_has_bits(s)) {
        return rats_fail(err, errlen, SR_ERR_INVAL_ARG, "no PCR selected for %s", id);
    }
    sel->count++;
    return SR_ERR_OK;
}

/* 手順 3、4: tpm20-pcr-selection → TPML_PCR_SELECTION。省略時の扱いと範囲の検査もここで行う */
static int
build_selection(const struct lyd_node *input, const TPML_PCR_SELECTION *banks, uint32_t pcr_count,
        TPML_PCR_SELECTION *sel, char *err, size_t errlen)
{
    struct ly_set *set = NULL;
    uint8_t sizeof_select = (uint8_t)((pcr_count + 7) / 8);
    uint32_t i;
    int rc = SR_ERR_OK;

    if (sizeof_select > TPM2_PCR_SELECT_MAX) {
        sizeof_select = TPM2_PCR_SELECT_MAX;
    }
    memset(sel, 0, sizeof *sel);

    if (lyd_find_xpath(input, XPATH_SELECTION, &set)) {
        return rats_fail(err, errlen, SR_ERR_LY, "lyd_find_xpath(%s): %s", XPATH_SELECTION, ly_last_logmsg());
    }

    if (set->count == 0) {
        /* selection が無い: tpm20-pcr-bank のすべての bank とすべての PCR */
        for (i = 0; !rc && i < banks->count; i++) {
            TPMS_PCR_SELECTION *s = &sel->pcrSelections[sel->count++];

            s->hash = banks->pcrSelections[i].hash;
            s->sizeofSelect = sizeof_select;
            rc = select_all_of_bank(&banks->pcrSelections[i], pcr_count, s, err, errlen);
        }
    }
    for (i = 0; !rc && i < set->count; i++) {
        rc = add_selection_entry(set->dnodes[i], banks, pcr_count, sizeof_select, sel, err, errlen);
    }

    ly_set_free(set, NULL);
    return rc;
}

static const EVP_MD *
md_from_alg(TPM2_ALG_ID alg)
{
    switch (alg) {
    case TPM2_ALG_SHA1:
        return EVP_sha1();
    case TPM2_ALG_SHA256:
        return EVP_sha256();
    case TPM2_ALG_SHA384:
        return EVP_sha384();
    case TPM2_ALG_SHA512:
        return EVP_sha512();
    default:
        return NULL;
    }
}

/* 手順 6 の自己検査: TPM が返した TPMS_ATTEST の magic、type、extraData（= nonce）を確かめる */
static int
check_attest(const TPM2B_ATTEST *quoted, const TPM2B_DATA *nonce, TPMS_ATTEST *attest, char *err, size_t errlen)
{
    size_t off = 0;
    TSS2_RC rc;

    rc = Tss2_MU_TPMS_ATTEST_Unmarshal(quoted->attestationData, quoted->size, &off, attest);
    if (rc) {
        return rats_fail(err, errlen, -1, "Tss2_MU_TPMS_ATTEST_Unmarshal failed (0x%08" PRIx32 ")", rc);
    }
    if ((attest->magic != TPM2_GENERATED_VALUE) || (attest->type != TPM2_ST_ATTEST_QUOTE)) {
        return rats_fail(err, errlen, -1, "TPM returned an unexpected attestation structure (magic 0x%08" PRIx32 ", type 0x%04x)",
                attest->magic, attest->type);
    }
    if ((attest->extraData.size != nonce->size) || memcmp(attest->extraData.buffer, nonce->buffer, nonce->size)) {
        return rats_fail(err, errlen, -1, "extraData of the quote does not match the nonce");
    }
    return 0;
}

/* 手順 7: PCR 値を selection の順に連結し、AK の署名方式のハッシュにかける（TPM2_Quote の pcrDigest と同じ計算） */
static int
compute_pcr_digest(TPM2_ALG_ID hash, const struct rats_pcr_values *values, TPM2B_DIGEST *digest, char *err, size_t errlen)
{
    const EVP_MD *md = md_from_alg(hash);
    EVP_MD_CTX *ctx;
    unsigned int len = 0;
    uint32_t i;
    int ok;

    if (!md) {
        return rats_fail(err, errlen, -1, "AK signing hash 0x%04x is not supported for pcrDigest", hash);
    }
    ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return rats_fail(err, errlen, -1, "EVP_MD_CTX_new failed");
    }
    ok = EVP_DigestInit_ex(ctx, md, NULL);
    for (i = 0; ok && i < values->count; i++) {
        ok = EVP_DigestUpdate(ctx, values->digest[i].buffer, values->digest[i].size);
    }
    ok = ok && EVP_DigestFinal_ex(ctx, digest->buffer, &len);
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        return rats_fail(err, errlen, -1, "EVP digest of PCR values failed");
    }
    digest->size = (UINT16)len;
    return 0;
}

static double
ms_since(const struct timespec *t0)
{
    struct timespec t1;

    clock_gettime(CLOCK_MONOTONIC, &t1);
    return (double)(t1.tv_sec - t0->tv_sec) * 1e3 + (double)(t1.tv_nsec - t0->tv_nsec) / 1e6;
}

/*
 * 手順 5〜7 の 1 回分: Quote → PCR_Read → pcrDigest の照合。
 * 0 = 成功（q に結果が入っている）、1 = pcrDigest が合わない（Quote と PCR_Read の間に PCR が extend された。やり直せる）、
 * -1 = 失敗（err に理由）。0 以外のときは q->quoted と q->sig を解放して NULL にする
 */
static int
quote_once(struct rats_attester *app, const TPM2B_DATA *nonce, const TPML_PCR_SELECTION *sel, struct quote_result *q,
        char *err, size_t errlen)
{
    const TPM2B_DIGEST *expected = &q->attest.attested.quote.pcrDigest;
    struct timespec t0;
    double quote_ms, read_ms;
    TPM2B_DIGEST digest;
    int ret = -1;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    if (rats_tpm_quote(&app->tpm, nonce, sel, &q->quoted, &q->sig, err, errlen)) {
        return -1;
    }
    quote_ms = ms_since(&t0);

    clock_gettime(CLOCK_MONOTONIC, &t0);
    if (rats_tpm_pcr_read(&app->tpm, sel, &q->pcrs, err, errlen)) {
        goto discard;
    }
    read_ms = ms_since(&t0);
    SRPLG_LOG_INF(RATS_PLG_NAME, "TPM2_Quote %.1f ms, TPM2_PCR_Read %.1f ms (%" PRIu32 " PCRs)", quote_ms, read_ms, q->pcrs.count);

    if (check_attest(q->quoted, nonce, &q->attest, err, errlen) ||
            compute_pcr_digest(app->tpm.sig_hash, &q->pcrs, &digest, err, errlen)) {
        goto discard;
    }
    if ((digest.size == expected->size) && !memcmp(digest.buffer, expected->buffer, digest.size)) {
        return 0;
    }
    ret = 1;

discard:
    Esys_Free(q->quoted);
    Esys_Free(q->sig);
    q->quoted = NULL;
    q->sig = NULL;
    return ret;
}

/* 手順 5〜7: pcrDigest が合わなければ conf.quote_retry 回までやり直す。呼び出し側が tpm_lock を持つ */
static int
quote_with_retry(struct rats_attester *app, const TPM2B_DATA *nonce, const TPML_PCR_SELECTION *sel, struct quote_result *q,
        char *err, size_t errlen)
{
    unsigned attempt;   /* 何回目の Quote か（1 から） */
    int ret;

    for (attempt = 1; (ret = quote_once(app, nonce, sel, q, err, errlen)) == 1; attempt++) {
        if (attempt > app->conf.quote_retry) {
            return rats_fail(err, errlen, -1, "PCRs changed during quote (pcrDigest mismatch after %u attempts)", attempt);
        }
        SRPLG_LOG_WRN(RATS_PLG_NAME, "pcrDigest does not match the PCR values read; retrying (%u/%u)", attempt,
                app->conf.quote_retry);
    }
    return ret;
}

/*
 * --- 出力の木を組み立てる補助関数（手順 9）---
 * 値は文字列で渡す（binary は base64、identityref は module:identity の形）。libyang がその場で値を検証する。
 * 失敗したら err に「building output (ノード名): libyang のメッセージ」を書いて -1 を返す
 */

/* leaf を 1 つ足す */
static int
add_term(struct lyd_node *parent, const char *name, const char *value, char *err, size_t errlen)
{
    if (lyd_new_term(parent, NULL, name, value, LYD_NEW_VAL_OUTPUT, NULL)) {
        return rats_fail(err, errlen, -1, "building output (%s): %s", name, ly_last_logmsg());
    }
    return 0;
}

/* binary 型の leaf を 1 つ足す。buf を base64（改行無し）にして渡す */
static int
add_binary(struct lyd_node *parent, const char *name, const uint8_t *buf, size_t len, char *err, size_t errlen)
{
    char *b64 = malloc(4 * ((len + 2) / 3) + 1);
    int ret;

    if (!b64) {
        return rats_fail(err, errlen, -1, "out of memory");
    }
    EVP_EncodeBlock((unsigned char *)b64, buf, (int)len);
    ret = add_term(parent, name, b64, err, errlen);
    free(b64);
    return ret;
}

/* list の要素を 1 つ足して *node に返す。key が NULL ならキーの無い list（lyd_new_inner() では作れない） */
static int
add_list(struct lyd_node *parent, const char *name, const char *key, struct lyd_node **node, char *err, size_t errlen)
{
    LY_ERR lrc;

    if (key) {
        lrc = lyd_new_list(parent, NULL, name, LYD_NEW_VAL_OUTPUT, node, key);
    } else {
        lrc = lyd_new_list(parent, NULL, name, LYD_NEW_VAL_OUTPUT, node);
    }
    if (lrc) {
        return rats_fail(err, errlen, -1, "building output (%s): %s", name, ly_last_logmsg());
    }
    return 0;
}

/* 手順 6、8、9: marshal して output の木を組み立てる */
static int
build_output(const struct rats_attester *app, struct lyd_node *output, const TPML_PCR_SELECTION *sel,
        const struct quote_result *q, char *err, size_t errlen)
{
    uint8_t abuf[sizeof(TPM2B_ATTEST)], sbuf[sizeof(TPMT_SIGNATURE)];
    size_t alen = 0, slen = 0;
    char uptime[16], key[4];
    struct sysinfo si;
    struct lyd_node *resp, *upv, *pv;
    uint32_t i, k = 0;
    unsigned idx;
    TSS2_RC trc;

    trc = Tss2_MU_TPM2B_ATTEST_Marshal(q->quoted, abuf, sizeof abuf, &alen);
    if (!trc) {
        trc = Tss2_MU_TPMT_SIGNATURE_Marshal(q->sig, sbuf, sizeof sbuf, &slen);
    }
    if (trc) {
        return rats_fail(err, errlen, -1, "marshalling the quote failed (0x%08" PRIx32 ")", trc);
    }
    if (sysinfo(&si)) {
        si.uptime = 0;
    }
    snprintf(uptime, sizeof uptime, "%" PRIu32, (uint32_t)si.uptime);

    if (add_list(output, "tpm20-attestation-response", NULL, &resp, err, errlen) ||
            add_term(resp, "certificate-name", app->conf.certificate_name, err, errlen) ||
            add_binary(resp, "quote-data", abuf, alen, err, errlen) ||
            add_binary(resp, "quote-signature", sbuf, slen, err, errlen) ||
            add_term(resp, "up-time", uptime, err, errlen)) {
        return -1;
    }

    /* unsigned-pcr-values: bank ごと、PCR 番号の昇順。q->pcrs は同じ順に並んでいる */
    for (i = 0; i < sel->count; i++) {
        const TPMS_PCR_SELECTION *s = &sel->pcrSelections[i];

        if (add_list(resp, "unsigned-pcr-values", NULL, &upv, err, errlen) ||
                add_term(upv, "tpm20-hash-algo", rats_identity_from_alg(s->hash), err, errlen)) {
            return -1;
        }
        for (idx = 0; idx < 8u * s->sizeofSelect && idx < TPM2_MAX_PCRS; idx++) {
            if (!rats_pcr_isset(s->pcrSelect, idx)) {
                continue;
            }
            if (k >= q->pcrs.count) {
                return rats_fail(err, errlen, -1, "TPM returned fewer PCR values (%" PRIu32 ") than selected", q->pcrs.count);
            }
            snprintf(key, sizeof key, "%u", idx);
            if (add_list(upv, "pcr-values", key, &pv, err, errlen) ||
                    add_binary(pv, "pcr-value", q->pcrs.digest[k].buffer, q->pcrs.digest[k].size, err, errlen)) {
                return -1;
            }
            k++;
        }
    }
    if (k != q->pcrs.count) {
        return rats_fail(err, errlen, -1, "TPM returned %" PRIu32 " PCR values but %" PRIu32 " were selected", q->pcrs.count, k);
    }
    return 0;
}

/*
 * 手順 1〜9。sr_error_t を返す（SR_ERR_OK 以外のとき err に理由）。
 * 戻り値が SR_ERR_INVAL_ARG なら入力の誤り（invalid-value）、それ以外の失敗は operation-failed として返される（§3.6）
 */
static int
challenge_response(struct rats_attester *app, const struct lyd_node *input, struct lyd_node *output, char *err, size_t errlen)
{
    TPML_PCR_SELECTION banks, sel;
    TPM2B_DATA nonce;
    struct quote_result *q;
    int rc;

    /* 1. 設定は RPC のたびに running から読み直す（古い設定を使わない） */
    if (rats_load_pcr_banks(app->run_sess, &app->conf, &banks, err, errlen)) {
        return SR_ERR_OPERATION_FAILED;
    }

    /* 2.yang moduleのinputのnonceを取得*/
    rc = get_nonce(input, &app->conf, &nonce, err, errlen);
    if (rc) {
        return rc;
    }

    /*3.yang moduleのinputのPCR selectionを取得*/
    rc = build_selection(input, &banks, app->tpm.pcr_count, &sel, err, errlen);
    if (rc) {
        return rc;
    }

    /* Qouteを実行*/
    q = calloc(1, sizeof *q);
    if (!q) {
        return rats_fail(err, errlen, SR_ERR_NO_MEMORY, "out of memory");
    }
    pthread_mutex_lock(&app->tpm_lock);
    rc = quote_with_retry(app, &nonce, &sel, q, err, errlen);
    pthread_mutex_unlock(&app->tpm_lock);

    /* 出力の組み立て */
    if (!rc) {
        rc = build_output(app, output, &sel, q, err, errlen);
    }
    if (rc) {
        rc = SR_ERR_OPERATION_FAILED;
    } else {
        SRPLG_LOG_INF(RATS_PLG_NAME, "quote returned: certificate-name=%s resetCount=%" PRIu32 " clock=%" PRIu64 " %" PRIu32 " PCRs",
                app->conf.certificate_name, q->attest.clockInfo.resetCount, q->attest.clockInfo.clock, q->pcrs.count);
    }

    Esys_Free(q->quoted);
    Esys_Free(q->sig);
    free(q);
    return rc;
}

static int
rpc_cb(sr_session_ctx_t *session, uint32_t sub_id, const char *op_path, const struct lyd_node *input,
        sr_event_t event, uint32_t operation_id, struct lyd_node *output, void *private_data)
{
    struct rats_attester *app = private_data;
    char err[RATS_ERRLEN];
    int rc;

    (void)sub_id; (void)event; (void)operation_id;

    /* 0 */
    audit_log(session);

    /* 1〜9 */
    rc = challenge_response(app, input, output, err, sizeof err);
    if (rc) {
        SRPLG_LOG_ERR(RATS_PLG_NAME, "%s: %s", op_path, err);
        rats_nc_error(session, (rc == SR_ERR_INVAL_ARG) ? "invalid-value" : "operation-failed", err);
    }
    return rc;   /* 10. 成功したときは、この後 sysrepo が出力を検証する（leafref の certificate-name など） */
}

int
rats_tpm20_cra_subscribe(struct rats_attester *app, sr_session_ctx_t *sess)
{
    return sr_rpc_subscribe_tree(sess, RATS_XPATH_TPM20_RPC, rpc_cb, app, 0, 0, &app->sub);
}
