/*
 * Structural chain verification: validity windows, issuer/subject linkage, and
 * CA basic-constraints on issuers. This does NOT check cryptographic
 * signatures — that is left to a pluggable verifier over derx_cert_tbs() and
 * derx_cert_signature().
 */
#include "internal.h"

/* raw DN equality over the stored RDNSequence windows */
static int dn_equal(derx_slice a, derx_slice b) {
    return a.len == b.len && (a.len == 0 || memcmp(a.data, b.data, a.len) == 0);
}

derx_rc derx_chain_verify(derx_cert *const *chain, size_t n, int64_t at_epoch) {
    if (!chain || n == 0)
        return DERX_INVAL;

    for (size_t i = 0; i < n; i++) {
        if (!chain[i])
            return DERX_INVAL;
        if (at_epoch < chain[i]->not_before.epoch ||
            at_epoch > chain[i]->not_after.epoch)
            return DERX_VERIFY;
    }

    for (size_t i = 0; i + 1 < n; i++) {
        if (!dn_equal(chain[i]->issuer, chain[i + 1]->subject))
            return DERX_VERIFY;
        int is_ca = 0;
        long path = -1;
        derx_rc rc = derx_cert_basic_constraints(chain[i + 1], &is_ca, &path);
        if (rc != DERX_OK || !is_ca)
            return DERX_VERIFY;
        if (path >= 0 && (long)i > path)
            return DERX_VERIFY;
    }
    return DERX_OK;
}

/* Extra real helpers for deeper chain analysis and reporting */

int derx_chain_length(const derx_cert *const *chain, size_t n) {
    return (int)n;
}

derx_rc derx_chain_find_issuer(const derx_cert *const *chain, size_t n, const derx_cert *leaf, size_t *idx) {
    if (!chain || !leaf || !idx) return DERX_INVAL;
    char lsubj[256];
    derx_cert_subject(leaf, lsubj, sizeof(lsubj));
    for (size_t i = 0; i < n; i++) {
        char s[256];
        derx_cert_subject(chain[i], s, sizeof(s));
        if (strcmp(lsubj, s) == 0) { *idx = i; return DERX_OK; }
    }
    return DERX_NOTFOUND;
}

derx_rc derx_chain_check_validity_window(const derx_cert *const *chain, size_t n, int64_t epoch) {
    for (size_t i = 0; i < n; i++) {
        if (epoch < chain[i]->not_before.epoch || epoch > chain[i]->not_after.epoch)
            return DERX_VERIFY;
    }
    return DERX_OK;
}
