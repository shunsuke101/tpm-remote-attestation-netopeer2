/*
 * plugin.c — sysrepo-plugind の入口。doc/design/05_challenge_response.md §3.4（初期化と後始末）と共通の補助関数。
 *
 * sysrepo-plugind は rats-attester.so を dlopen し、sr_plugin_init_cb() と sr_plugin_cleanup_cb() を dlsym で探して呼ぶ
 * （sysrepo/src/executables/sysrepo-plugind.c）。セッション（running）は sysrepo-plugind が作って渡してくるので、
 * 自分では sr_connect も sr_disconnect もしない（設計書 §3.4 の 6、9）。
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libyang/libyang.h>
#include <sysrepo.h>
#include <sysrepo/error_format.h>   /* sr_session_set_netconf_error()（well-known error format "NETCONF" の helper） */

#include "attester.h"

#ifndef RATS_ATTESTER_CONF
#define RATS_ATTESTER_CONF "/etc/rats-attester.conf"
#endif

/* identityref の値と TPM2_ALG_ID の対応。identity は "module:identity" の形（libyang の lyd_get_value() が返す形で、
 * lyd_new_term() に渡す JSON 形式でもある） */
#define ALG_MODULE "ietf-tcg-algs:"

static const struct {
    const char *identity;
    TPM2_ALG_ID alg;
} hash_algs[] = {
    { ALG_MODULE "TPM_ALG_SHA1",   TPM2_ALG_SHA1 },
    { ALG_MODULE "TPM_ALG_SHA256", TPM2_ALG_SHA256 },
    { ALG_MODULE "TPM_ALG_SHA384", TPM2_ALG_SHA384 },
    { ALG_MODULE "TPM_ALG_SHA512", TPM2_ALG_SHA512 },
};

#define HASH_ALG_COUNT (sizeof hash_algs / sizeof hash_algs[0])

TPM2_ALG_ID
rats_alg_from_identity(const char *identity)
{
    size_t i;
    const char *colon;

    if (!identity) {
        return TPM2_ALG_NULL;
    }
    /* モジュール名（':' まで）は見ずに、identity の名前だけを比べる */
    colon = strchr(identity, ':');
    if (colon) {
        identity = colon + 1;
    }
    for (i = 0; i < HASH_ALG_COUNT; i++) {
        if (!strcmp(identity, hash_algs[i].identity + strlen(ALG_MODULE))) {
            return hash_algs[i].alg;
        }
    }
    return TPM2_ALG_NULL;
}

const char *
rats_identity_from_alg(TPM2_ALG_ID alg)
{
    size_t i;

    for (i = 0; i < HASH_ALG_COUNT; i++) {
        if (hash_algs[i].alg == alg) {
            return hash_algs[i].identity;
        }
    }
    return NULL;
}

void
rats_nc_error(sr_session_ctx_t *sess, const char *error_tag, const char *msg)
{
    /* §3.6: error-type は常に application。error-path と error-info は付けない */
    sr_session_set_netconf_error(sess, "application", error_tag, NULL, NULL, msg, 0);
}

int
rats_schema_has_node(sr_session_ctx_t *sess, const char *xpath)
{
    const struct ly_ctx *ctx;
    const struct lysc_node *node;

    ctx = sr_session_acquire_context(sess);
    node = lys_find_path(ctx, NULL, xpath, 0);
    sr_session_release_context(sess);
    return node != NULL;
}

/* running の tpm20-pcr-bank の 1 エントリ → *b（hash と PCR のビットマップ） */
static int
bank_from_entry(const struct lyd_node *entry, TPMS_PCR_SELECTION *b, char *errmsg, size_t errlen)
{
    const struct lyd_node *child;
    struct lyd_node *node;
    const char *id;
    unsigned long idx;

    /* tpm20-hash-algo は list のキーなので必ずある */
    if (lyd_find_path(entry, "tpm20-hash-algo", 0, &node)) {
        return rats_fail(errmsg, errlen, SR_ERR_LY, "tpm20-pcr-bank without tpm20-hash-algo");
    }
    id = lyd_get_value(node);
    b->hash = rats_alg_from_identity(id);
    if (b->hash == TPM2_ALG_NULL) {
        return rats_fail(errmsg, errlen, SR_ERR_UNSUPPORTED, "tpm20-pcr-bank %s: hash algorithm not supported by this attester", id);
    }
    b->sizeofSelect = TPM2_PCR_SELECT_MAX;
    for (child = lyd_child(entry); child; child = child->next) {
        if (strcmp(LYD_NAME(child), "pcr-index")) {
            continue;
        }
        idx = strtoul(lyd_get_value(child), NULL, 10);   /* 型 pcr は 0..31 を YANG が保証している */
        if (idx >= TPM2_MAX_PCRS) {
            return rats_fail(errmsg, errlen, SR_ERR_INVAL_ARG, "tpm20-pcr-bank %s: pcr-index %lu out of range", id, idx);
        }
        rats_pcr_set(b->pcrSelect, idx);
    }
    return SR_ERR_OK;
}

int
rats_load_pcr_banks(sr_session_ctx_t *sess, const struct rats_conf *conf, TPML_PCR_SELECTION *banks,
        char *errmsg, size_t errlen)
{
    sr_data_t *data = NULL;
    struct ly_set *set = NULL;
    struct lyd_node *node;
    char xpath[RATS_ERRLEN];
    uint32_t i;
    int rc;

    memset(banks, 0, sizeof *banks);

    snprintf(xpath, sizeof xpath, RATS_XPATH_SUPPORT "/tpms/tpm[name='%s']", conf->tpm_name);
    rc = sr_get_data(sess, xpath, 0, 0, 0, &data);
    if (rc) {
        return rats_fail(errmsg, errlen, rc, "sr_get_data(%s): %s", xpath, sr_strerror(rc));
    }
    if (!data || !data->tree) {
        rc = rats_fail(errmsg, errlen, SR_ERR_NOT_FOUND, "tpm[name='%s'] is not configured in running ", conf->tpm_name);
        goto cleanup;
    }

    /* RPC 出力の certificate-name（leafref）の参照先があること */
    snprintf(xpath, sizeof xpath, RATS_XPATH_SUPPORT "/tpms/tpm[name='%s']/certificates/certificate[name='%s']",
            conf->tpm_name, conf->certificate_name);
    if (lyd_find_path(data->tree, xpath, 0, &node)) {
        rc = rats_fail(errmsg, errlen, SR_ERR_NOT_FOUND, "certificate[name='%s'] is not configured under tpm[name='%s'] ",
                conf->certificate_name, conf->tpm_name);
        goto cleanup;
    }

    snprintf(xpath, sizeof xpath, RATS_XPATH_SUPPORT "/tpms/tpm[name='%s']/tpm20-pcr-bank", conf->tpm_name);
    if (lyd_find_xpath(data->tree, xpath, &set)) {
        rc = rats_fail(errmsg, errlen, SR_ERR_LY, "lyd_find_xpath(%s): %s", xpath, ly_last_logmsg());
        goto cleanup;
    }
    for (i = 0; i < set->count; i++) {
        if (banks->count >= TPM2_NUM_PCR_BANKS) {
            rc = rats_fail(errmsg, errlen, SR_ERR_INVAL_ARG, "more than %d tpm20-pcr-bank entries", TPM2_NUM_PCR_BANKS);
            goto cleanup;
        }
        rc = bank_from_entry(set->dnodes[i], &banks->pcrSelections[banks->count], errmsg, errlen);
        if (rc) {
            goto cleanup;
        }
        banks->count++;
    }
    if (banks->count == 0) {
        rc = rats_fail(errmsg, errlen, SR_ERR_NOT_FOUND, "tpm[name='%s'] has no tpm20-pcr-bank (doc/design/04 §5)", conf->tpm_name);
    }

cleanup:
    ly_set_free(set, NULL);
    sr_release_data(data);
    return rc;
}

/* §3.4 の 7: 設定が TPM と矛盾していないか */
static int
check_config_against_tpm(const struct rats_attester *app, const TPML_PCR_SELECTION *banks, char *errmsg, size_t errlen)
{
    uint32_t i;
    unsigned idx;

    for (i = 0; i < banks->count; i++) {
        const TPMS_PCR_SELECTION *b = &banks->pcrSelections[i];
        const char *id = rats_identity_from_alg(b->hash);

        if (!rats_tpm_has_bank(&app->tpm, b->hash)) {
            return rats_fail(errmsg, errlen, SR_ERR_INVAL_ARG, "tpm20-pcr-bank %s is configured but the TPM has no PCRs in that bank", id);
        }
        for (idx = app->tpm.pcr_count; idx < TPM2_MAX_PCRS; idx++) {
            if (rats_pcr_isset(b->pcrSelect, idx)) {
                /* 設定としては許すが、その PCR を要求されると invalid-value になる（テスト E-8） */
                SRPLG_LOG_WRN(RATS_PLG_NAME, "tpm20-pcr-bank %s contains PCR %u but the TPM has only %" PRIu32 " PCRs",
                        id, idx, app->tpm.pcr_count);
            }
        }
    }
    return SR_ERR_OK;
}

static void
bytes_to_hex(const uint8_t *in, size_t len, char *out, size_t outlen)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len && 2 * i + 2 < outlen; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0f];
    }
    out[(2 * i < outlen) ? 2 * i : outlen - 1] = '\0';
}

/* TPM と AK の情報を INF のログに出す。AK の name は、運用者が登録済みの値と照合するためのもの（§3.4 の 4） */
static void
log_tpm_info(const struct rats_attester *app)
{
    char hex[2 * sizeof(((TPM2B_NAME *)0)->name) + 1];
    uint32_t i;

    bytes_to_hex(app->tpm.ak_name.name, app->tpm.ak_name.size, hex, sizeof hex);
    SRPLG_LOG_INF(RATS_PLG_NAME, "TPM 2.0 manufacturer=%s pcr-count=%" PRIu32 "; AK 0x%08" PRIx32 " name=%s",
            app->tpm.manufacturer, app->tpm.pcr_count, app->conf.ak_handle, hex);
    for (i = 0; i < app->tpm.banks.count && i < TPM2_NUM_PCR_BANKS; i++) {
        const TPMS_PCR_SELECTION *s = &app->tpm.banks.pcrSelections[i];
        const char *id = rats_identity_from_alg(s->hash);

        bytes_to_hex(s->pcrSelect, s->sizeofSelect, hex, sizeof hex);
        SRPLG_LOG_INF(RATS_PLG_NAME, "TPM bank %s (0x%04x): pcrSelect=%s", id ? id : "?", s->hash, hex);
    }
}

/*
 * モジュールの変更の「所有者」になるための購読。処理は何もしない。
 * sysrepo は、変更を（SR_SUBSCR_PASSIVE 無しで）購読しているプロセスがいる間だけ、そのモジュールの running の設定を
 * operational に入れる（sysrepo/src/sysrepo_types.h:386-388）。これが無いと、§3.7 の状態データだけが operational に
 * 現れ、設定と並べて見られない。
 */
static int
change_cb(sr_session_ctx_t *session, uint32_t sub_id, const char *module_name, const char *xpath, sr_event_t event,
        uint32_t operation_id, void *private_data)
{
    (void)session; (void)sub_id; (void)xpath; (void)event; (void)operation_id; (void)private_data;

    SRPLG_LOG_INF(RATS_PLG_NAME, "configuration of %s changed; it is re-read on the next RPC", module_name);
    return SR_ERR_OK;
}

static void
app_destroy(struct rats_attester *app)
{
    if (!app) {
        return;
    }
    /* §3.4 の 9 の順: 購読を外す → セッションを閉じる → TPM を閉じる → 設定を解放する */
    if (app->sub) {
        sr_unsubscribe(app->sub);
    }
    if (app->run_sess) {
        sr_session_stop(app->run_sess);
    }
    rats_tpm_finalize(&app->tpm);
    rats_conf_free(&app->conf);
    pthread_mutex_destroy(&app->tpm_lock);
    free(app);
}

/*sysrepo-plugindがrats-attester.soをdlopenし、dlsymでこの関数を呼び出し実行する*/
int
sr_plugin_init_cb(sr_session_ctx_t *session, void **private_data)
{
    struct rats_attester *app;
    TPML_PCR_SELECTION banks;
    const char *conf_path;
    char err[RATS_ERRLEN], hex[2 * TPM2_PCR_SELECT_MAX + 1];
    uint32_t i;
    int rc;

    app = calloc(1, sizeof *app);
    if (!app) {
        SRPLG_LOG_ERR(RATS_PLG_NAME, "calloc failed");
        return SR_ERR_NO_MEMORY;
    }
    pthread_mutex_init(&app->tpm_lock, NULL);
    rats_conf_defaults(&app->conf);

    /* 1. 設定ファイル */
    conf_path = getenv("RATS_ATTESTER_CONF");
    if (!conf_path) {
        conf_path = RATS_ATTESTER_CONF;
    }
    if (rats_conf_load(&app->conf, conf_path, err, sizeof err)) {
        SRPLG_LOG_ERR(RATS_PLG_NAME, "config: %s", err);
        rc = SR_ERR_INVAL_ARG;
        goto fail;
    }
    SRPLG_LOG_INF(RATS_PLG_NAME, "config %s: tcti=%s tpm-name=%s certificate-name=%s ak-handle=0x%08" PRIx32
            " hardware-based=%s nonce=%zu..%zu quote-retry=%u", conf_path, app->conf.tcti, app->conf.tpm_name,
            app->conf.certificate_name, app->conf.ak_handle, app->conf.hardware_based ? "true" : "false",
            app->conf.nonce_min, app->conf.nonce_max, app->conf.quote_retry);

    /* 2〜5. TPM と AK */
    if (rats_tpm_init(&app->tpm, app->conf.tcti, app->conf.ak_handle, err, sizeof err)) {
        SRPLG_LOG_ERR(RATS_PLG_NAME, "TPM: %s", err);
        rc = SR_ERR_OPERATION_FAILED;
        goto fail;
    }
    log_tpm_info(app);

    /* 6. sysrepo には自分で接続しない。コールバック用に running のセッションだけ作る */
    rc = sr_session_start(sr_session_get_connection(session), SR_DS_RUNNING, &app->run_sess);
    if (rc) {
        SRPLG_LOG_ERR(RATS_PLG_NAME, "sr_session_start(running): %s", sr_strerror(rc));
        goto fail;
    }

    /* 7. running の設定を確かめる */
    if ((rc = rats_load_pcr_banks(session, &app->conf, &banks, err, sizeof err)) ||
            (rc = check_config_against_tpm(app, &banks, err, sizeof err))) {
        SRPLG_LOG_ERR(RATS_PLG_NAME, "running config: %s", err);
        goto fail;
    }
    for (i = 0; i < banks.count; i++) {
        const TPMS_PCR_SELECTION *b = &banks.pcrSelections[i];

        bytes_to_hex(b->pcrSelect, b->sizeofSelect, hex, sizeof hex);
        SRPLG_LOG_INF(RATS_PLG_NAME, "tpm20-pcr-bank %s: pcrSelect=%s", rats_identity_from_alg(b->hash), hex);
    }

    /* 8. 購読（すべて app->sub を共有し、1 スレッドで直列に処理される） */
    if ((rc = rats_tpm20_cra_subscribe(app, session)) || (rc = rats_log_retrieval_subscribe(app, session)) ||
            (rc = rats_support_structures_subscribe(app, session)) ||
            (rc = sr_module_change_subscribe(session, RATS_MOD_NAME, NULL, change_cb, app, 0, SR_SUBSCR_DONE_ONLY,
            &app->sub))) {
        SRPLG_LOG_ERR(RATS_PLG_NAME, "subscribe: %s", sr_strerror(rc));
        goto fail;
    }

    SRPLG_LOG_INF(RATS_PLG_NAME, "initialized: serving %s", RATS_XPATH_TPM20_RPC);
    *private_data = app;
    return SR_ERR_OK;

fail:
    /* 初期化に失敗した plugin の cleanup は呼ばれないので、ここで片付ける */
    app_destroy(app);
    return rc;
}

/* 終了時に sysrepo-plugind が呼ぶ。関数の型は sysrepo-plugind が決めているので、使わない session も引数から消せない。
 * 使わない引数は -Wextra（-Wunused-parameter）で警告になるので、(void)session; と書いて「わざと使っていない」と示す */
void
sr_plugin_cleanup_cb(sr_session_ctx_t *session, void *private_data)
{
    (void)session;

    app_destroy(private_data);
}
