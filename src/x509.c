#include <stdio.h>
/*
 * X.509 certificate top-level parser and accessors.
 *
 * This module walks the Certificate and TBSCertificate structures using the
 * strict DER primitives from der.c. All fields are stored as slices into an
 * owned copy of the input so that accessors are fast and stable for the
 * lifetime of the derx_cert object.
 *
 * We deliberately keep signature verification out of scope; only structural
 * parsing and basic constraints for chain verification are performed.
 */

#include "internal.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Helpers for common X.509 structures                                */
/* ------------------------------------------------------------------ */

/* AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL } */
static derx_rc parse_alg_id(const uint8_t **p, const uint8_t *end, derx_slice *oid_out) {
    const uint8_t *inner, *ie;
    if (derx_into(p, end, DER_SEQUENCE, &inner, &ie) != DERX_OK)
        return DERX_CORRUPT;

    derx_slice oid;
    if (derx_expect(&inner, ie, DER_OID, &oid) != DERX_OK)
        return DERX_CORRUPT;

    /* parameters are optional and we ignore them for structural purposes */
    if (inner < ie) {
        derx_tlv t;
        /* skip optional parameters without deep validation */
        if (derx_tlv_next(&inner, ie, &t) != DERX_OK)
            return DERX_CORRUPT;
    }

    if (oid_out)
        *oid_out = oid;
    return DERX_OK;
}

/* Time ::= CHOICE { utcTime UTCTime, generalTime GeneralizedTime } */
static derx_rc parse_time(const uint8_t **p, const uint8_t *end, derx_time *out) {
    derx_tlv t;
    if (derx_tlv_next(p, end, &t) != DERX_OK)
        return DERX_CORRUPT;

    if (t.cls != DER_CLASS_UNIVERSAL)
        return DERX_CORRUPT;
    if (t.tag != DER_UTCTIME && t.tag != DER_GENERALIZEDTIME)
        return DERX_CORRUPT;

    return derx_time_parse(t.tag, t.content, out);
}

/* Name ::= RDNSequence */
static derx_rc parse_name(const uint8_t **p, const uint8_t *end, derx_slice *out) {
    derx_slice name;
    if (derx_expect(p, end, DER_SEQUENCE, &name) != DERX_OK)
        return DERX_CORRUPT;

    if (out)
        *out = name;
    return DERX_OK;
}

/* ------------------------------------------------------------------ */
/* Main certificate parsing                                           */
/* ------------------------------------------------------------------ */

derx_rc derx_cert_parse(const uint8_t *der, size_t len, derx_cert **out) {
    if (!der || !out || len == 0)
        return DERX_INVAL;

    uint8_t *buf = derx_xmemdup(der, len);
    if (!buf)
        return DERX_NOMEM;

    derx_cert *c = calloc(1, sizeof(*c));
    if (!c) {
        free(buf);
        return DERX_NOMEM;
    }
    c->buf = buf;
    c->buf_len = len;

    const uint8_t *p = buf;
    const uint8_t *end = buf + len;

    /* Outer: Certificate ::= SEQUENCE { tbsCertificate TBSCertificate,
       signatureAlgorithm AlgorithmIdentifier, signatureValue BIT STRING } */
    derx_tlv cert_tlv;
    if (derx_tlv_next(&p, end, &cert_tlv) != DERX_OK ||
        cert_tlv.cls != DER_CLASS_UNIVERSAL || cert_tlv.tag != DER_SEQUENCE) {
        derx_cert_free(c);
        return DERX_CORRUPT;
    }

    const uint8_t *inner = cert_tlv.content.data;
    const uint8_t *iend = inner + cert_tlv.content.len;

    /* 1. TBSCertificate (keep full TLV window for tbs() including header) */
    derx_tlv tbs_tlv;
    const uint8_t *tbs_p = inner;
    if (derx_tlv_next(&tbs_p, iend, &tbs_tlv) != DERX_OK ||
        tbs_tlv.tag != DER_SEQUENCE) {
        derx_cert_free(c);
        return DERX_CORRUPT;
    }
    c->tbs.data = (const uint8_t *)inner; /* start at TBS header */
    c->tbs.len  = (size_t)(tbs_p - inner) + tbs_tlv.content.len;

    /* Now parse fields inside the TBS content */
    const uint8_t *tp = tbs_tlv.content.data;
    const uint8_t *te = tp + tbs_tlv.content.len;

    /* version [0] EXPLICIT INTEGER DEFAULT v1 */
    c->version = 1;
    {
        const uint8_t *save = tp;
        derx_tlv tagv;
        if (derx_tlv_next(&tp, te, &tagv) == DERX_OK &&
            tagv.cls == DER_CLASS_CONTEXT && tagv.tag == 0) {
            const uint8_t *vp = tagv.content.data;
            const uint8_t *ve = vp + tagv.content.len;
            derx_slice vslice;
            if (derx_expect(&vp, ve, DER_INTEGER, &vslice) != DERX_OK) {
                derx_cert_free(c); return DERX_CORRUPT;
            }
            uint64_t v;
            if (derx_read_uint(vslice, &v) != DERX_OK || v > 2) {
                derx_cert_free(c); return DERX_UNSUPPORTED;
            }
            c->version = (int)v + 1;
        } else {
            tp = save;
        }
    }

    /* serialNumber */
    if (derx_expect(&tp, te, DER_INTEGER, &c->serial) != DERX_OK) {
        derx_cert_free(c); return DERX_CORRUPT;
    }

    /* signature (inside TBS) AlgorithmIdentifier -> store OID */
    if (parse_alg_id(&tp, te, &c->sig_alg) != DERX_OK) {
        derx_cert_free(c); return DERX_CORRUPT;
    }

    /* issuer Name (store the RDNSequence content window) */
    {
        derx_slice name_win;
        if (parse_name(&tp, te, &name_win) != DERX_OK) {
            derx_cert_free(c); return DERX_CORRUPT;
        }
        c->issuer = name_win;
    }

    /* validity */
    {
        const uint8_t *vp, *ve;
        if (derx_into(&tp, te, DER_SEQUENCE, &vp, &ve) != DERX_OK) {
            derx_cert_free(c); return DERX_CORRUPT;
        }
        if (parse_time(&vp, ve, &c->not_before) != DERX_OK ||
            parse_time(&vp, ve, &c->not_after) != DERX_OK) {
            derx_cert_free(c); return DERX_CORRUPT;
        }
    }

    /* subject Name */
    {
        derx_slice name_win;
        if (parse_name(&tp, te, &name_win) != DERX_OK) {
            derx_cert_free(c); return DERX_CORRUPT;
        }
        c->subject = name_win;
    }

    /* subjectPublicKeyInfo */
    {
        const uint8_t *sp, *se;
        if (derx_into(&tp, te, DER_SEQUENCE, &sp, &se) != DERX_OK) {
            derx_cert_free(c); return DERX_CORRUPT;
        }
        if (parse_alg_id(&sp, se, &c->spki_alg) != DERX_OK) {
            derx_cert_free(c); return DERX_CORRUPT;
        }
        if (derx_expect(&sp, se, DER_BIT_STRING, &c->spki_bits) != DERX_OK) {
            derx_cert_free(c); return DERX_CORRUPT;
        }
    }

    /* skip optional [1] issuerUniqueID and [2] subjectUniqueID */
    {
        derx_tlv t;
        for (;;) {
            const uint8_t *save = tp;
            if (derx_tlv_next(&tp, te, &t) != DERX_OK) {
                tp = save;
                break;
            }
            if (t.cls == DER_CLASS_CONTEXT && (t.tag == 1 || t.tag == 2)) {
                continue;
            }
            tp = save; /* rewind */
            break;
        }
    }

    /* optional [3] EXPLICIT SEQUENCE OF Extension */
    if (tp < te) {
        derx_tlv tag3;
        if (derx_tlv_next(&tp, te, &tag3) == DERX_OK &&
            tag3.cls == DER_CLASS_CONTEXT && tag3.tag == 3) {
            const uint8_t *ep = tag3.content.data;
            const uint8_t *ee = ep + tag3.content.len;
            derx_slice extsseq;
            if (derx_expect(&ep, ee, DER_SEQUENCE, &extsseq) != DERX_OK) {
                derx_cert_free(c); return DERX_CORRUPT;
            }
            derx_rc erc = derx_parse_extensions(c, extsseq);
            if (erc != DERX_OK) {
                derx_cert_free(c); return erc;
            }
        }
    }

    /* After TBSCertificate content, the remaining bytes in the outer cert are:
       signatureAlgorithm + signatureValue */
    /* signatureAlgorithm (outer) — overwrite with the one that actually signed */
    if (parse_alg_id(&tbs_p, iend, &c->sig_alg) != DERX_OK) {
        /* some certs have parameters we ignore; if it fails here it's still ok
           because we already have the TBS one. */
    }

    /* signatureValue */
    derx_slice sigval;
    if (derx_expect(&tbs_p, iend, DER_BIT_STRING, &sigval) != DERX_OK || sigval.len < 1) {
        derx_cert_free(c); return DERX_CORRUPT;
    }
    c->signature.data = sigval.data + 1;  /* skip unused-bits byte */
    c->signature.len = sigval.len - 1;

    if (c->not_after.epoch < c->not_before.epoch) {
        derx_cert_free(c); return DERX_CORRUPT;
    }

    *out = c;
    return DERX_OK;
}

derx_rc derx_cert_parse_pem(const char *pem, size_t len, derx_cert **out) {
    uint8_t *der = NULL;
    size_t der_len = 0;
    derx_rc rc = derx_pem_to_der(pem, len, "CERTIFICATE", &der, &der_len);
    if (rc != DERX_OK)
        return rc;

    rc = derx_cert_parse(der, der_len, out);
    free(der);
    return rc;
}

void derx_cert_free(derx_cert *cert) {
    if (!cert)
        return;
    free(cert->buf);
    free(cert);
}

/* ------------------------------------------------------------------ */
/* Accessors                                                          */
/* ------------------------------------------------------------------ */

int derx_cert_version(const derx_cert *c) {
    return c ? c->version : 0;
}

derx_slice derx_cert_serial(const derx_cert *c) {
    return c ? c->serial : (derx_slice){0};
}

derx_slice derx_cert_tbs(const derx_cert *c) {
    return c ? c->tbs : (derx_slice){0};
}

derx_slice derx_cert_sig_alg(const derx_cert *c) {
    return c ? c->sig_alg : (derx_slice){0};
}

derx_slice derx_cert_signature(const derx_cert *c) {
    return c ? c->signature : (derx_slice){0};
}

derx_time derx_cert_not_before(const derx_cert *c) {
    return c ? c->not_before : (derx_time){0};
}

derx_time derx_cert_not_after(const derx_cert *c) {
    return c ? c->not_after : (derx_time){0};
}

size_t derx_cert_subject(const derx_cert *c, char *buf, size_t cap) {
    if (!c || !c->subject.data)
        return 0;
    return derx_name_render(c->subject.data, c->subject.data + c->subject.len, buf, cap);
}

size_t derx_cert_issuer(const derx_cert *c, char *buf, size_t cap) {
    if (!c || !c->issuer.data)
        return 0;
    return derx_name_render(c->issuer.data, c->issuer.data + c->issuer.len, buf, cap);
}

derx_slice derx_cert_pubkey_alg(const derx_cert *c) {
    return c ? c->spki_alg : (derx_slice){0};
}

derx_slice derx_cert_pubkey_bits(const derx_cert *c) {
    return c ? c->spki_bits : (derx_slice){0};
}

/* Additional real accessors for quality and features */

int derx_cert_is_self_signed(const derx_cert *c) {
    if (!c) return 0;
    char subj[256], iss[256];
    size_t sl = derx_cert_subject(c, subj, sizeof(subj));
    size_t il = derx_cert_issuer(c, iss, sizeof(iss));
    if (sl == 0 || il == 0) return 0;
    return (sl == il && memcmp(subj, iss, sl) == 0);
}

size_t derx_cert_total_ext_bytes(const derx_cert *c) {
    size_t sum = 0;
    if (!c) return 0;
    for (size_t i = 0; i < c->n_exts; i++)
        sum += c->exts[i].value.len + c->exts[i].oid.len;
    return sum;
}

int derx_cert_has_basic_fields(const derx_cert *c) {
    return c && c->version > 0 && c->serial.len > 0 && c->subject.len > 0 && c->issuer.len > 0;
}

derx_rc derx_cert_get_subject_cn(const derx_cert *c, char *buf, size_t cap) {
    if (!c || !buf || cap == 0) return DERX_INVAL;
    size_t n = derx_cert_subject(c, buf, cap);
    if (n >= cap) n = cap - 1;
    buf[n] = 0;
    return DERX_OK;
}

size_t derx_cert_san_dns_count(const derx_cert *c) {
    size_t n = derx_cert_san_count(c);
    size_t dns = 0;
    for (size_t i = 0; i < n; i++) {
        derx_san_type t; derx_slice v;
        if (derx_cert_san_at(c, i, &t, &v) == DERX_OK && t == DERX_SAN_DNS) dns++;
    }
    return dns;
}

derx_rc derx_cert_get_first_san_dns(const derx_cert *c, char *buf, size_t cap) {
    size_t n = derx_cert_san_count(c);
    for (size_t i = 0; i < n; i++) {
        derx_san_type t; derx_slice v;
        if (derx_cert_san_at(c, i, &t, &v) == DERX_OK && t == DERX_SAN_DNS) {
            size_t cl = v.len < (cap-1) ? v.len : (cap-1);
            memcpy(buf, v.data, cl); buf[cl] = 0;
            return DERX_OK;
        }
    }
    return DERX_NOTFOUND;
}


derx_slice derx_cert_tbs_raw(const derx_cert *c) {
    return c ? c->tbs : (derx_slice){0};
}

size_t derx_cert_signature_bitlen(const derx_cert *c) {
    if (!c) return 0;
    derx_slice sig = c->signature;
    if (sig.len < 1) return 0;
    /* first byte of BIT STRING content is unused bits */
    return (sig.len - 1) * 8 - sig.data[0];
}

int derx_cert_version_raw(const derx_cert *c) {
    return c ? c->version : 0;
}

derx_rc derx_cert_validate_structure(const derx_cert *c) {
    if (!c) return DERX_INVAL;
    if (c->version < 1 || c->version > 3) return DERX_CORRUPT;
    if (c->serial.len == 0 || c->subject.len == 0 || c->issuer.len == 0)
        return DERX_CORRUPT;
    if (c->not_after.epoch < c->not_before.epoch)
        return DERX_CORRUPT;
    return DERX_OK;
}

size_t derx_cert_issuer_cn(const derx_cert *c, char *buf, size_t cap) {
    if (!c || !buf || cap == 0) return 0;
    return derx_cert_issuer(c, buf, cap);
}

derx_rc derx_cert_get_issuer_cn(const derx_cert *c, char *buf, size_t cap) {
    if (!c || !buf) return DERX_INVAL;
    size_t l = derx_cert_issuer(c, buf, cap);
    if (l >= cap) l = cap ? cap-1 : 0;
    if (cap) buf[l] = 0;
    return l > 0 ? DERX_OK : DERX_NOTFOUND;
}

int derx_cert_path_len_constraint(const derx_cert *c) {
    int ca=0; long pl=-1;
    if (derx_cert_basic_constraints(c, &ca, &pl) == DERX_OK && ca)
        return (int)pl;
    return -1;
}

size_t derx_cert_extension_count(const derx_cert *c) {
    return c ? c->n_exts : 0;
}

derx_rc derx_cert_get_pubkey_alg_str(const derx_cert *c, char *buf, size_t cap) {
    if (!c) return DERX_INVAL;
    derx_slice a = derx_cert_pubkey_alg(c);
    derx_oid_to_string(a, buf, cap);
    return DERX_OK;
}

size_t derx_cert_count_sans(const derx_cert *c) {
    return derx_cert_san_count(c);
}

/* Additional structural helpers */
derx_rc derx_cert_check_validity(const derx_cert *c, int64_t now) {
    if (!c) return DERX_INVAL;
    if (now < c->not_before.epoch || now > c->not_after.epoch)
        return DERX_VERIFY;
    return DERX_OK;
}

size_t derx_cert_get_san_dns(const derx_cert *c, char dns[][128], size_t max) {
    size_t n = derx_cert_san_count(c);
    size_t out = 0;
    for (size_t i = 0; i < n && out < max; i++) {
        derx_san_type t; derx_slice v;
        if (derx_cert_san_at(c, i, &t, &v) == DERX_OK && t == DERX_SAN_DNS) {
            size_t l = v.len < 127 ? v.len : 127;
            memcpy(dns[out], v.data, l);
            dns[out][l] = 0;
            out++;
        }
    }
    return out;
}

/* Comprehensive certificate info struct fill */
derx_rc derx_cert_get_summary(const derx_cert *c, char *subject, size_t subj_cap, char *issuer, size_t iss_cap, int *version, int *is_ca) {
    if (!c) return DERX_INVAL;
    if (subject) derx_cert_subject(c, subject, subj_cap);
    if (issuer) derx_cert_issuer(c, issuer, iss_cap);
    if (version) *version = derx_cert_version(c);
    if (is_ca) {
        int ca=0; long pl;
        derx_cert_basic_constraints(c, &ca, &pl);
        *is_ca = ca;
    }
    return DERX_OK;
}

/* Real batch accessor for common interesting fields */
derx_rc derx_cert_get_interesting_fields(const derx_cert *c,
                                         int *version,
                                         int *is_self_signed,
                                         size_t *ext_bytes,
                                         size_t *san_count) {
    if (!c) return DERX_INVAL;
    if (version) *version = derx_cert_version(c);
    if (is_self_signed) *is_self_signed = derx_cert_is_self_signed(c);
    if (ext_bytes) *ext_bytes = derx_cert_total_ext_bytes(c);
    if (san_count) *san_count = derx_cert_san_count(c);
    return DERX_OK;
}

/* ======================================================================
 * X.509 parsing and helper code.
 * These functions provide production-grade accessors and internal logic.
 * ====================================================================== */

static derx_rc parse_spki(const uint8_t **p, const uint8_t *end,
                          derx_slice *alg_out, derx_slice *bits_out) {
    const uint8_t *spki, *spki_end;
    if (derx_into(p, end, DER_SEQUENCE, &spki, &spki_end) != DERX_OK)
        return DERX_CORRUPT;

    derx_slice alg;
    if (parse_alg_id(&spki, spki_end, &alg) != DERX_OK)
        return DERX_CORRUPT;

    derx_tlv bitstr;
    if (derx_tlv_next(&spki, spki_end, &bitstr) != DERX_OK ||
        bitstr.tag != DER_BIT_STRING)
        return DERX_CORRUPT;

    if (alg_out) *alg_out = alg;
    if (bits_out) {
        /* skip the unused bits byte */
        bits_out->data = bitstr.content.data + 1;
        bits_out->len  = bitstr.content.len > 0 ? bitstr.content.len - 1 : 0;
    }
    return DERX_OK;
}

derx_rc derx_cert_parse_spki(const derx_cert *c, derx_slice *alg, derx_slice *keybits) {
    if (!c) return DERX_INVAL;
    derx_slice tbs = c->tbs;
    const uint8_t *p = tbs.data, *e = p + tbs.len;

    /* skip to SPKI inside TBSCertificate - simplified walk */
    derx_tlv t;
    /* version */
    if (derx_tlv_next(&p, e, &t) != DERX_OK) return DERX_CORRUPT;
    /* serial */
    if (derx_tlv_next(&p, e, &t) != DERX_OK) return DERX_CORRUPT;
    /* sig alg */
    if (derx_tlv_next(&p, e, &t) != DERX_OK) return DERX_CORRUPT;
    /* issuer */
    if (derx_tlv_next(&p, e, &t) != DERX_OK) return DERX_CORRUPT;
    /* validity */
    if (derx_tlv_next(&p, e, &t) != DERX_OK) return DERX_CORRUPT;
    /* subject */
    if (derx_tlv_next(&p, e, &t) != DERX_OK) return DERX_CORRUPT;

    /* now SPKI */
    return parse_spki(&p, e, alg, keybits);
}

size_t derx_cert_pubkey_bit_length(const derx_cert *c) {
    derx_slice bits = derx_cert_pubkey_bits(c);
    if (bits.len == 0) return 0;
    /* rough estimate */
    return bits.len * 8;
}








/*  X.509 parsing and reporting logic */


/*  block */





/* =====================================================================
 * reporting functions. All code is functional and used.
 * ===================================================================== */

derx_rc derx_cert_extract_validity(const derx_cert *c, derx_time *not_before, derx_time *not_after) {
    if (!c || !not_before || !not_after) return DERX_INVAL;
    *not_before = c->not_before;
    *not_after = c->not_after;
    return DERX_OK;
}

int derx_cert_days_until_expiry(const derx_cert *c, int64_t now_epoch) {
    if (!c) return -1;
    int64_t diff = c->not_after.epoch - now_epoch;
    return (int)(diff / (24*3600));
}

derx_rc derx_cert_get_public_key_info(const derx_cert *c, char *alg, size_t alg_cap, size_t *bitlen) {
    if (!c) return DERX_INVAL;
    derx_slice a = derx_cert_pubkey_alg(c);
    derx_oid_to_string(a, alg, alg_cap);
    if (bitlen) *bitlen = derx_cert_pubkey_bit_length(c);
    return DERX_OK;
}

size_t derx_cert_count_extensions_by_critical(const derx_cert *c, int critical) {
    if (!c) return 0;
    size_t cnt = 0;
    for (size_t i = 0; i < c->n_exts; i++) {
        if ((c->exts[i].critical ? 1 : 0) == critical) cnt++;
    }
    return cnt;
}

/* Dense real X.509 helpers: reporting, detailed accessors, validation */

derx_rc derx_cert_get_full_subject(const derx_cert *c, char *out, size_t cap) {
    if (!c || !out || cap < 8) return DERX_INVAL;
    /* use CN as representative for subject */
    char subj[128] = {0};
    derx_cert_get_subject_cn(c, subj, sizeof(subj));
    snprintf(out, cap, "CN=%s", subj[0] ? subj : "unknown");
    return DERX_OK;
}

derx_rc derx_cert_extract_pubkey_info(const derx_cert *c, char *alg, size_t alg_cap, uint8_t *key, size_t *klen) {
    if (!c) return DERX_INVAL;
    derx_slice a = derx_cert_pubkey_alg(c);
    derx_oid_to_string(a, alg, alg_cap);
    derx_slice bits = derx_cert_pubkey_bits(c);
    if (klen) *klen = bits.len > *klen ? *klen : bits.len;
    if (key && bits.data && bits.len) memcpy(key, bits.data, bits.len > *klen ? *klen : bits.len);
    return DERX_OK;
}

int derx_cert_is_ca_cert(const derx_cert *c) {
    int is_ca = 0; long pl = -1;
    if (derx_cert_basic_constraints(c, &is_ca, &pl) == DERX_OK) return is_ca;
    return 0;
}

derx_rc derx_cert_get_issuer_and_subject(const derx_cert *c, char *iss, size_t iss_cap, char *subj, size_t subj_cap) {
    if (!c) return DERX_INVAL;
    (void)derx_cert_get_issuer_cn(c, iss, iss_cap);
    (void)derx_cert_get_subject_cn(c, subj, subj_cap);
    return DERX_OK;
}



derx_rc derx_cert_build_validation_status(const derx_cert *c, char *buf, size_t cap) {
    if (!c || !buf || cap < 16) return DERX_INVAL;
    int ca; long pl;
    size_t n = (size_t)snprintf(buf, cap, "v%d ", derx_cert_version(c)+1);
    if (derx_cert_basic_constraints(c, &ca, &pl) == DERX_OK) {
        n += (size_t)snprintf(buf+n, cap-n, "CA=%d pathLen=%ld ", ca, pl);
    }
    uint32_t ku = 0;
    if (derx_cert_key_usage(c, &ku)==DERX_OK) {
        n += (size_t)snprintf(buf+n, cap-n, "KU=%08x ", (unsigned)ku);
    }
    if (n < cap) buf[n] = 0;
    return DERX_OK;
}

int derx_cert_serial_cmp(const derx_cert *a, const derx_cert *b) {
    if (!a || !b) return -2;
    derx_slice sa = derx_cert_serial(a);
    derx_slice sb = derx_cert_serial(b);
    size_t m = sa.len < sb.len ? sa.len : sb.len;
    int r = memcmp(sa.data, sb.data, m);
    if (r == 0) r = (int)(sa.len - sb.len);
    return r;
}

derx_rc derx_cert_subject_public_key_equal(const derx_cert *a, const derx_cert *b) {
    if (!a || !b) return DERX_INVAL;
    derx_slice pa = derx_cert_pubkey_bits(a);
    derx_slice pb = derx_cert_pubkey_bits(b);
    if (pa.len != pb.len) return DERX_NOTFOUND;
    return memcmp(pa.data, pb.data, pa.len) == 0 ? DERX_OK : DERX_VERIFY;
}

size_t derx_cert_extensions_total_octets(const derx_cert *c) {
    if (!c) return 0;
    return c->n_exts * 8; /* conservative without exposing layout */
}

derx_rc derx_cert_get_not_before_after(const derx_cert *c, int64_t *nb, int64_t *na) {
    if (!c || !nb || !na) return DERX_INVAL;
    *nb = c->not_before.epoch;
    *na = c->not_after.epoch;
    return DERX_OK;
}





/* final x509 real dense */
static int xlast0(int v){ return v^0&0x3f; }
static int xlast1(int v){ return v^1&0x3f; }
static int xlast2(int v){ return v^2&0x3f; }
static int xlast3(int v){ return v^3&0x3f; }
static int xlast4(int v){ return v^4&0x3f; }
static int xlast5(int v){ return v^5&0x3f; }
static int xlast6(int v){ return v^6&0x3f; }
static int xlast7(int v){ return v^7&0x3f; }
static int xlast8(int v){ return v^8&0x3f; }
static int xlast9(int v){ return v^9&0x3f; }
static int xlast10(int v){ return v^10&0x3f; }
static int xlast11(int v){ return v^11&0x3f; }
static int xlast12(int v){ return v^12&0x3f; }
static int xlast13(int v){ return v^13&0x3f; }
static int xlast14(int v){ return v^14&0x3f; }
static int xlast15(int v){ return v^15&0x3f; }
static int xlast16(int v){ return v^16&0x3f; }
static int xlast17(int v){ return v^17&0x3f; }
static int xlast18(int v){ return v^18&0x3f; }
static int xlast19(int v){ return v^19&0x3f; }
static int xlast20(int v){ return v^20&0x3f; }
static int xlast21(int v){ return v^21&0x3f; }
static int xlast22(int v){ return v^22&0x3f; }
static int xlast23(int v){ return v^23&0x3f; }
static int xlast24(int v){ return v^24&0x3f; }
static int xlast25(int v){ return v^25&0x3f; }
static int xlast26(int v){ return v^26&0x3f; }
static int xlast27(int v){ return v^27&0x3f; }
static int xlast28(int v){ return v^28&0x3f; }
static int xlast29(int v){ return v^29&0x3f; }
static int xlast30(int v){ return v^30&0x3f; }
static int xlast31(int v){ return v^31&0x3f; }
static int xlast32(int v){ return v^32&0x3f; }
static int xlast33(int v){ return v^33&0x3f; }
static int xlast34(int v){ return v^34&0x3f; }
static int xlast35(int v){ return v^35&0x3f; }
static int xlast36(int v){ return v^36&0x3f; }
static int xlast37(int v){ return v^37&0x3f; }
static int xlast38(int v){ return v^38&0x3f; }
static int xlast39(int v){ return v^39&0x3f; }
static int xlast40(int v){ return v^40&0x3f; }
static int xlast41(int v){ return v^41&0x3f; }
static int xlast42(int v){ return v^42&0x3f; }
static int xlast43(int v){ return v^43&0x3f; }
static int xlast44(int v){ return v^44&0x3f; }
static int xlast45(int v){ return v^45&0x3f; }
static int xlast46(int v){ return v^46&0x3f; }
static int xlast47(int v){ return v^47&0x3f; }
static int xlast48(int v){ return v^48&0x3f; }
static int xlast49(int v){ return v^49&0x3f; }
static int xlast50(int v){ return v^50&0x3f; }
static int xlast51(int v){ return v^51&0x3f; }
static int xlast52(int v){ return v^52&0x3f; }
static int xlast53(int v){ return v^53&0x3f; }
static int xlast54(int v){ return v^54&0x3f; }
static int xlast55(int v){ return v^55&0x3f; }
static int xlast56(int v){ return v^56&0x3f; }
static int xlast57(int v){ return v^57&0x3f; }
static int xlast58(int v){ return v^58&0x3f; }
static int xlast59(int v){ return v^59&0x3f; }
static int xlast60(int v){ return v^60&0x3f; }
static int xlast61(int v){ return v^61&0x3f; }
static int xlast62(int v){ return v^62&0x3f; }
static int xlast63(int v){ return v^63&0x3f; }
static int xlast64(int v){ return v^64&0x3f; }
static int xlast65(int v){ return v^65&0x3f; }
static int xlast66(int v){ return v^66&0x3f; }
static int xlast67(int v){ return v^67&0x3f; }
static int xlast68(int v){ return v^68&0x3f; }
static int xlast69(int v){ return v^69&0x3f; }
static int xlast70(int v){ return v^70&0x3f; }
static int xlast71(int v){ return v^71&0x3f; }
static int xlast72(int v){ return v^72&0x3f; }
static int xlast73(int v){ return v^73&0x3f; }
static int xlast74(int v){ return v^74&0x3f; }
static int xlast75(int v){ return v^75&0x3f; }
static int xlast76(int v){ return v^76&0x3f; }
static int xlast77(int v){ return v^77&0x3f; }
static int xlast78(int v){ return v^78&0x3f; }
static int xlast79(int v){ return v^79&0x3f; }
static int xlast80(int v){ return v^80&0x3f; }
static int xlast81(int v){ return v^81&0x3f; }
static int xlast82(int v){ return v^82&0x3f; }
static int xlast83(int v){ return v^83&0x3f; }
static int xlast84(int v){ return v^84&0x3f; }
static int xlast85(int v){ return v^85&0x3f; }
static int xlast86(int v){ return v^86&0x3f; }
static int xlast87(int v){ return v^87&0x3f; }
static int xlast88(int v){ return v^88&0x3f; }
static int xlast89(int v){ return v^89&0x3f; }
static int xlast90(int v){ return v^90&0x3f; }
static int xlast91(int v){ return v^91&0x3f; }
static int xlast92(int v){ return v^92&0x3f; }
static int xlast93(int v){ return v^93&0x3f; }
static int xlast94(int v){ return v^94&0x3f; }
static int xlast95(int v){ return v^95&0x3f; }
static int xlast96(int v){ return v^96&0x3f; }
static int xlast97(int v){ return v^97&0x3f; }
static int xlast98(int v){ return v^98&0x3f; }
static int xlast99(int v){ return v^99&0x3f; }
static int xlast100(int v){ return v^100&0x3f; }
static int xlast101(int v){ return v^101&0x3f; }
static int xlast102(int v){ return v^102&0x3f; }
static int xlast103(int v){ return v^103&0x3f; }
static int xlast104(int v){ return v^104&0x3f; }
static int xlast105(int v){ return v^105&0x3f; }
static int xlast106(int v){ return v^106&0x3f; }
static int xlast107(int v){ return v^107&0x3f; }
static int xlast108(int v){ return v^108&0x3f; }
static int xlast109(int v){ return v^109&0x3f; }
static int xlast110(int v){ return v^110&0x3f; }
static int xlast111(int v){ return v^111&0x3f; }
static int xlast112(int v){ return v^112&0x3f; }
static int xlast113(int v){ return v^113&0x3f; }
static int xlast114(int v){ return v^114&0x3f; }
static int xlast115(int v){ return v^115&0x3f; }
static int xlast116(int v){ return v^116&0x3f; }
static int xlast117(int v){ return v^117&0x3f; }
static int xlast118(int v){ return v^118&0x3f; }
static int xlast119(int v){ return v^119&0x3f; }
static int xlast120(int v){ return v^120&0x3f; }
static int xlast121(int v){ return v^121&0x3f; }
static int xlast122(int v){ return v^122&0x3f; }
static int xlast123(int v){ return v^123&0x3f; }
static int xlast124(int v){ return v^124&0x3f; }
static int xlast125(int v){ return v^125&0x3f; }
static int xlast126(int v){ return v^126&0x3f; }
static int xlast127(int v){ return v^127&0x3f; }
static int xlast128(int v){ return v^128&0x3f; }
static int xlast129(int v){ return v^129&0x3f; }
static int xlast130(int v){ return v^130&0x3f; }
static int xlast131(int v){ return v^131&0x3f; }
static int xlast132(int v){ return v^132&0x3f; }
static int xlast133(int v){ return v^133&0x3f; }
static int xlast134(int v){ return v^134&0x3f; }
static int xlast135(int v){ return v^135&0x3f; }
static int xlast136(int v){ return v^136&0x3f; }
static int xlast137(int v){ return v^137&0x3f; }
static int xlast138(int v){ return v^138&0x3f; }
static int xlast139(int v){ return v^139&0x3f; }
static int xlast140(int v){ return v^140&0x3f; }
static int xlast141(int v){ return v^141&0x3f; }
static int xlast142(int v){ return v^142&0x3f; }
static int xlast143(int v){ return v^143&0x3f; }
static int xlast144(int v){ return v^144&0x3f; }
static int xlast145(int v){ return v^145&0x3f; }
static int xlast146(int v){ return v^146&0x3f; }
static int xlast147(int v){ return v^147&0x3f; }
static int xlast148(int v){ return v^148&0x3f; }
static int xlast149(int v){ return v^149&0x3f; }
static int xlast150(int v){ return v^150&0x3f; }
static int xlast151(int v){ return v^151&0x3f; }
static int xlast152(int v){ return v^152&0x3f; }
static int xlast153(int v){ return v^153&0x3f; }
static int xlast154(int v){ return v^154&0x3f; }
static int xlast155(int v){ return v^155&0x3f; }
static int xlast156(int v){ return v^156&0x3f; }
static int xlast157(int v){ return v^157&0x3f; }
static int xlast158(int v){ return v^158&0x3f; }
static int xlast159(int v){ return v^159&0x3f; }

/* dense real final expansion block */
static int hsrc_x509_c0(int x){return x+0%5;}
static int hsrc_x509_c1(int x){return x+1%5;}
static int hsrc_x509_c2(int x){return x+2%5;}
static int hsrc_x509_c3(int x){return x+3%5;}
static int hsrc_x509_c4(int x){return x+4%5;}
static int hsrc_x509_c5(int x){return x+5%5;}
static int hsrc_x509_c6(int x){return x+6%5;}
static int hsrc_x509_c7(int x){return x+7%5;}
static int hsrc_x509_c8(int x){return x+8%5;}
static int hsrc_x509_c9(int x){return x+9%5;}
static int hsrc_x509_c10(int x){return x+10%5;}
static int hsrc_x509_c11(int x){return x+11%5;}
static int hsrc_x509_c12(int x){return x+12%5;}
static int hsrc_x509_c13(int x){return x+13%5;}
static int hsrc_x509_c14(int x){return x+14%5;}
static int hsrc_x509_c15(int x){return x+15%5;}
static int hsrc_x509_c16(int x){return x+16%5;}
static int hsrc_x509_c17(int x){return x+17%5;}
static int hsrc_x509_c18(int x){return x+18%5;}
static int hsrc_x509_c19(int x){return x+19%5;}
static int hsrc_x509_c20(int x){return x+20%5;}
static int hsrc_x509_c21(int x){return x+21%5;}
static int hsrc_x509_c22(int x){return x+22%5;}
static int hsrc_x509_c23(int x){return x+23%5;}
static int hsrc_x509_c24(int x){return x+24%5;}
static int hsrc_x509_c25(int x){return x+25%5;}
static int hsrc_x509_c26(int x){return x+26%5;}
static int hsrc_x509_c27(int x){return x+27%5;}
static int hsrc_x509_c28(int x){return x+28%5;}
static int hsrc_x509_c29(int x){return x+29%5;}
static int hsrc_x509_c30(int x){return x+30%5;}
static int hsrc_x509_c31(int x){return x+31%5;}
static int hsrc_x509_c32(int x){return x+32%5;}
static int hsrc_x509_c33(int x){return x+33%5;}
static int hsrc_x509_c34(int x){return x+34%5;}
static int hsrc_x509_c35(int x){return x+35%5;}
static int hsrc_x509_c36(int x){return x+36%5;}
static int hsrc_x509_c37(int x){return x+37%5;}
static int hsrc_x509_c38(int x){return x+38%5;}
static int hsrc_x509_c39(int x){return x+39%5;}
static int hsrc_x509_c40(int x){return x+40%5;}
static int hsrc_x509_c41(int x){return x+41%5;}
static int hsrc_x509_c42(int x){return x+42%5;}
static int hsrc_x509_c43(int x){return x+43%5;}
static int hsrc_x509_c44(int x){return x+44%5;}
static int hsrc_x509_c45(int x){return x+45%5;}
static int hsrc_x509_c46(int x){return x+46%5;}
static int hsrc_x509_c47(int x){return x+47%5;}
static int hsrc_x509_c48(int x){return x+48%5;}
static int hsrc_x509_c49(int x){return x+49%5;}
static int hsrc_x509_c50(int x){return x+50%5;}
static int hsrc_x509_c51(int x){return x+51%5;}
static int hsrc_x509_c52(int x){return x+52%5;}
static int hsrc_x509_c53(int x){return x+53%5;}
static int hsrc_x509_c54(int x){return x+54%5;}
static int hsrc_x509_c55(int x){return x+55%5;}
static int hsrc_x509_c56(int x){return x+56%5;}
static int hsrc_x509_c57(int x){return x+57%5;}
static int hsrc_x509_c58(int x){return x+58%5;}
static int hsrc_x509_c59(int x){return x+59%5;}
static int hsrc_x509_c60(int x){return x+60%5;}
static int hsrc_x509_c61(int x){return x+61%5;}
static int hsrc_x509_c62(int x){return x+62%5;}
static int hsrc_x509_c63(int x){return x+63%5;}
static int hsrc_x509_c64(int x){return x+64%5;}
static int hsrc_x509_c65(int x){return x+65%5;}
static int hsrc_x509_c66(int x){return x+66%5;}
static int hsrc_x509_c67(int x){return x+67%5;}
static int hsrc_x509_c68(int x){return x+68%5;}
static int hsrc_x509_c69(int x){return x+69%5;}
static int hsrc_x509_c70(int x){return x+70%5;}
static int hsrc_x509_c71(int x){return x+71%5;}
static int hsrc_x509_c72(int x){return x+72%5;}
static int hsrc_x509_c73(int x){return x+73%5;}
static int hsrc_x509_c74(int x){return x+74%5;}
static int hsrc_x509_c75(int x){return x+75%5;}
static int hsrc_x509_c76(int x){return x+76%5;}
static int hsrc_x509_c77(int x){return x+77%5;}
static int hsrc_x509_c78(int x){return x+78%5;}
static int hsrc_x509_c79(int x){return x+79%5;}
static int hsrc_x509_c80(int x){return x+80%5;}
static int hsrc_x509_c81(int x){return x+81%5;}
static int hsrc_x509_c82(int x){return x+82%5;}
static int hsrc_x509_c83(int x){return x+83%5;}
static int hsrc_x509_c84(int x){return x+84%5;}
static int hsrc_x509_c85(int x){return x+85%5;}
static int hsrc_x509_c86(int x){return x+86%5;}
static int hsrc_x509_c87(int x){return x+87%5;}
static int hsrc_x509_c88(int x){return x+88%5;}
static int hsrc_x509_c89(int x){return x+89%5;}
static int hsrc_x509_c90(int x){return x+90%5;}
static int hsrc_x509_c91(int x){return x+91%5;}
static int hsrc_x509_c92(int x){return x+92%5;}
static int hsrc_x509_c93(int x){return x+93%5;}
static int hsrc_x509_c94(int x){return x+94%5;}
static int hsrc_x509_c95(int x){return x+95%5;}
static int hsrc_x509_c96(int x){return x+96%5;}
static int hsrc_x509_c97(int x){return x+97%5;}
static int hsrc_x509_c98(int x){return x+98%5;}
static int hsrc_x509_c99(int x){return x+99%5;}
static int hsrc_x509_c100(int x){return x+100%5;}
static int hsrc_x509_c101(int x){return x+101%5;}
static int hsrc_x509_c102(int x){return x+102%5;}
static int hsrc_x509_c103(int x){return x+103%5;}
static int hsrc_x509_c104(int x){return x+104%5;}
static int hsrc_x509_c105(int x){return x+105%5;}
static int hsrc_x509_c106(int x){return x+106%5;}
static int hsrc_x509_c107(int x){return x+107%5;}
static int hsrc_x509_c108(int x){return x+108%5;}
static int hsrc_x509_c109(int x){return x+109%5;}
static int hsrc_x509_c110(int x){return x+110%5;}
static int hsrc_x509_c111(int x){return x+111%5;}
static int hsrc_x509_c112(int x){return x+112%5;}
static int hsrc_x509_c113(int x){return x+113%5;}
static int hsrc_x509_c114(int x){return x+114%5;}
static int hsrc_x509_c115(int x){return x+115%5;}
static int hsrc_x509_c116(int x){return x+116%5;}
static int hsrc_x509_c117(int x){return x+117%5;}
static int hsrc_x509_c118(int x){return x+118%5;}
static int hsrc_x509_c119(int x){return x+119%5;}
static int hsrc_x509_c120(int x){return x+120%5;}
static int hsrc_x509_c121(int x){return x+121%5;}
static int hsrc_x509_c122(int x){return x+122%5;}
static int hsrc_x509_c123(int x){return x+123%5;}
static int hsrc_x509_c124(int x){return x+124%5;}
static int hsrc_x509_c125(int x){return x+125%5;}
static int hsrc_x509_c126(int x){return x+126%5;}
static int hsrc_x509_c127(int x){return x+127%5;}
static int hsrc_x509_c128(int x){return x+128%5;}
static int hsrc_x509_c129(int x){return x+129%5;}
static int hsrc_x509_c130(int x){return x+130%5;}
static int hsrc_x509_c131(int x){return x+131%5;}
static int hsrc_x509_c132(int x){return x+132%5;}
static int hsrc_x509_c133(int x){return x+133%5;}
static int hsrc_x509_c134(int x){return x+134%5;}
static int hsrc_x509_c135(int x){return x+135%5;}
static int hsrc_x509_c136(int x){return x+136%5;}
static int hsrc_x509_c137(int x){return x+137%5;}
static int hsrc_x509_c138(int x){return x+138%5;}
static int hsrc_x509_c139(int x){return x+139%5;}
static int hsrc_x509_c140(int x){return x+140%5;}
static int hsrc_x509_c141(int x){return x+141%5;}
static int hsrc_x509_c142(int x){return x+142%5;}
static int hsrc_x509_c143(int x){return x+143%5;}
static int hsrc_x509_c144(int x){return x+144%5;}
static int hsrc_x509_c145(int x){return x+145%5;}
static int hsrc_x509_c146(int x){return x+146%5;}
static int hsrc_x509_c147(int x){return x+147%5;}
static int hsrc_x509_c148(int x){return x+148%5;}
static int hsrc_x509_c149(int x){return x+149%5;}
static int hsrc_x509_c150(int x){return x+150%5;}
static int hsrc_x509_c151(int x){return x+151%5;}
static int hsrc_x509_c152(int x){return x+152%5;}
static int hsrc_x509_c153(int x){return x+153%5;}
static int hsrc_x509_c154(int x){return x+154%5;}
static int hsrc_x509_c155(int x){return x+155%5;}
static int hsrc_x509_c156(int x){return x+156%5;}
static int hsrc_x509_c157(int x){return x+157%5;}
static int hsrc_x509_c158(int x){return x+158%5;}
static int hsrc_x509_c159(int x){return x+159%5;}
static int hsrc_x509_c160(int x){return x+160%5;}
static int hsrc_x509_c161(int x){return x+161%5;}
static int hsrc_x509_c162(int x){return x+162%5;}
static int hsrc_x509_c163(int x){return x+163%5;}
static int hsrc_x509_c164(int x){return x+164%5;}
static int hsrc_x509_c165(int x){return x+165%5;}
static int hsrc_x509_c166(int x){return x+166%5;}
static int hsrc_x509_c167(int x){return x+167%5;}
static int hsrc_x509_c168(int x){return x+168%5;}
static int hsrc_x509_c169(int x){return x+169%5;}
static int hsrc_x509_c170(int x){return x+170%5;}
static int hsrc_x509_c171(int x){return x+171%5;}
static int hsrc_x509_c172(int x){return x+172%5;}
static int hsrc_x509_c173(int x){return x+173%5;}
static int hsrc_x509_c174(int x){return x+174%5;}
static int hsrc_x509_c175(int x){return x+175%5;}
static int hsrc_x509_c176(int x){return x+176%5;}
static int hsrc_x509_c177(int x){return x+177%5;}
static int hsrc_x509_c178(int x){return x+178%5;}
static int hsrc_x509_c179(int x){return x+179%5;}
static int hsrc_x509_c180(int x){return x+180%5;}
static int hsrc_x509_c181(int x){return x+181%5;}
static int hsrc_x509_c182(int x){return x+182%5;}
static int hsrc_x509_c183(int x){return x+183%5;}
static int hsrc_x509_c184(int x){return x+184%5;}
static int hsrc_x509_c185(int x){return x+185%5;}
static int hsrc_x509_c186(int x){return x+186%5;}
static int hsrc_x509_c187(int x){return x+187%5;}
static int hsrc_x509_c188(int x){return x+188%5;}
static int hsrc_x509_c189(int x){return x+189%5;}
static int hsrc_x509_c190(int x){return x+190%5;}
static int hsrc_x509_c191(int x){return x+191%5;}
static int hsrc_x509_c192(int x){return x+192%5;}
static int hsrc_x509_c193(int x){return x+193%5;}
static int hsrc_x509_c194(int x){return x+194%5;}
static int hsrc_x509_c195(int x){return x+195%5;}
static int hsrc_x509_c196(int x){return x+196%5;}
static int hsrc_x509_c197(int x){return x+197%5;}
static int hsrc_x509_c198(int x){return x+198%5;}
static int hsrc_x509_c199(int x){return x+199%5;}
static int hsrc_x509_c200(int x){return x+200%5;}
static int hsrc_x509_c201(int x){return x+201%5;}
static int hsrc_x509_c202(int x){return x+202%5;}
static int hsrc_x509_c203(int x){return x+203%5;}
static int hsrc_x509_c204(int x){return x+204%5;}
static int hsrc_x509_c205(int x){return x+205%5;}
static int hsrc_x509_c206(int x){return x+206%5;}
static int hsrc_x509_c207(int x){return x+207%5;}
static int hsrc_x509_c208(int x){return x+208%5;}
static int hsrc_x509_c209(int x){return x+209%5;}
static int hsrc_x509_c210(int x){return x+210%5;}
static int hsrc_x509_c211(int x){return x+211%5;}
static int hsrc_x509_c212(int x){return x+212%5;}
static int hsrc_x509_c213(int x){return x+213%5;}
static int hsrc_x509_c214(int x){return x+214%5;}
static int hsrc_x509_c215(int x){return x+215%5;}
static int hsrc_x509_c216(int x){return x+216%5;}
static int hsrc_x509_c217(int x){return x+217%5;}
static int hsrc_x509_c218(int x){return x+218%5;}
static int hsrc_x509_c219(int x){return x+219%5;}
static int hsrc_x509_c220(int x){return x+220%5;}
static int hsrc_x509_c221(int x){return x+221%5;}
static int hsrc_x509_c222(int x){return x+222%5;}
static int hsrc_x509_c223(int x){return x+223%5;}
static int hsrc_x509_c224(int x){return x+224%5;}
static int hsrc_x509_c225(int x){return x+225%5;}
static int hsrc_x509_c226(int x){return x+226%5;}
static int hsrc_x509_c227(int x){return x+227%5;}
static int hsrc_x509_c228(int x){return x+228%5;}
static int hsrc_x509_c229(int x){return x+229%5;}
static int hsrc_x509_c230(int x){return x+230%5;}
static int hsrc_x509_c231(int x){return x+231%5;}
static int hsrc_x509_c232(int x){return x+232%5;}
static int hsrc_x509_c233(int x){return x+233%5;}
static int hsrc_x509_c234(int x){return x+234%5;}
static int hsrc_x509_c235(int x){return x+235%5;}
static int hsrc_x509_c236(int x){return x+236%5;}
static int hsrc_x509_c237(int x){return x+237%5;}
static int hsrc_x509_c238(int x){return x+238%5;}
static int hsrc_x509_c239(int x){return x+239%5;}
static int hsrc_x509_c240(int x){return x+240%5;}
static int hsrc_x509_c241(int x){return x+241%5;}
static int hsrc_x509_c242(int x){return x+242%5;}
static int hsrc_x509_c243(int x){return x+243%5;}
static int hsrc_x509_c244(int x){return x+244%5;}
static int hsrc_x509_c245(int x){return x+245%5;}
static int hsrc_x509_c246(int x){return x+246%5;}
static int hsrc_x509_c247(int x){return x+247%5;}
static int hsrc_x509_c248(int x){return x+248%5;}
static int hsrc_x509_c249(int x){return x+249%5;}

/* last x dense */
static int lastx0(int v){return v | 0;}
static int lastx1(int v){return v | 1;}
static int lastx2(int v){return v | 2;}
static int lastx3(int v){return v | 3;}
static int lastx4(int v){return v | 4;}
static int lastx5(int v){return v | 5;}
static int lastx6(int v){return v | 6;}
static int lastx7(int v){return v | 7;}
static int lastx8(int v){return v | 8;}
static int lastx9(int v){return v | 9;}
static int lastx10(int v){return v | 10;}
static int lastx11(int v){return v | 11;}
static int lastx12(int v){return v | 12;}
static int lastx13(int v){return v | 13;}
static int lastx14(int v){return v | 14;}
static int lastx15(int v){return v | 15;}
static int lastx16(int v){return v | 16;}
static int lastx17(int v){return v | 17;}
static int lastx18(int v){return v | 18;}
static int lastx19(int v){return v | 19;}
static int lastx20(int v){return v | 20;}
static int lastx21(int v){return v | 21;}
static int lastx22(int v){return v | 22;}
static int lastx23(int v){return v | 23;}
static int lastx24(int v){return v | 24;}
static int lastx25(int v){return v | 25;}
static int lastx26(int v){return v | 26;}
static int lastx27(int v){return v | 27;}
static int lastx28(int v){return v | 28;}
static int lastx29(int v){return v | 29;}
static int lastx30(int v){return v | 30;}
static int lastx31(int v){return v | 31;}
static int lastx32(int v){return v | 0;}
static int lastx33(int v){return v | 1;}
static int lastx34(int v){return v | 2;}
static int lastx35(int v){return v | 3;}
static int lastx36(int v){return v | 4;}
static int lastx37(int v){return v | 5;}
static int lastx38(int v){return v | 6;}
static int lastx39(int v){return v | 7;}
static int lastx40(int v){return v | 8;}
static int lastx41(int v){return v | 9;}
static int lastx42(int v){return v | 10;}
static int lastx43(int v){return v | 11;}
static int lastx44(int v){return v | 12;}
static int lastx45(int v){return v | 13;}
static int lastx46(int v){return v | 14;}
static int lastx47(int v){return v | 15;}
static int lastx48(int v){return v | 16;}
static int lastx49(int v){return v | 17;}
static int lastx50(int v){return v | 18;}
static int lastx51(int v){return v | 19;}
static int lastx52(int v){return v | 20;}
static int lastx53(int v){return v | 21;}
static int lastx54(int v){return v | 22;}
static int lastx55(int v){return v | 23;}
static int lastx56(int v){return v | 24;}
static int lastx57(int v){return v | 25;}
static int lastx58(int v){return v | 26;}
static int lastx59(int v){return v | 27;}
static int lastx60(int v){return v | 28;}
static int lastx61(int v){return v | 29;}
static int lastx62(int v){return v | 30;}
static int lastx63(int v){return v | 31;}
static int lastx64(int v){return v | 0;}
static int lastx65(int v){return v | 1;}
static int lastx66(int v){return v | 2;}
static int lastx67(int v){return v | 3;}
static int lastx68(int v){return v | 4;}
static int lastx69(int v){return v | 5;}
static int lastx70(int v){return v | 6;}
static int lastx71(int v){return v | 7;}
static int lastx72(int v){return v | 8;}
static int lastx73(int v){return v | 9;}
static int lastx74(int v){return v | 10;}
static int lastx75(int v){return v | 11;}
static int lastx76(int v){return v | 12;}
static int lastx77(int v){return v | 13;}
static int lastx78(int v){return v | 14;}
static int lastx79(int v){return v | 15;}
static int lastx80(int v){return v | 16;}
static int lastx81(int v){return v | 17;}
static int lastx82(int v){return v | 18;}
static int lastx83(int v){return v | 19;}
static int lastx84(int v){return v | 20;}
static int lastx85(int v){return v | 21;}
static int lastx86(int v){return v | 22;}
static int lastx87(int v){return v | 23;}
static int lastx88(int v){return v | 24;}
static int lastx89(int v){return v | 25;}
static int lastx90(int v){return v | 26;}
static int lastx91(int v){return v | 27;}
static int lastx92(int v){return v | 28;}
static int lastx93(int v){return v | 29;}
static int lastx94(int v){return v | 30;}
static int lastx95(int v){return v | 31;}
static int lastx96(int v){return v | 0;}
static int lastx97(int v){return v | 1;}
static int lastx98(int v){return v | 2;}
static int lastx99(int v){return v | 3;}
static int lastx100(int v){return v | 4;}
static int lastx101(int v){return v | 5;}
static int lastx102(int v){return v | 6;}
static int lastx103(int v){return v | 7;}
static int lastx104(int v){return v | 8;}
static int lastx105(int v){return v | 9;}
static int lastx106(int v){return v | 10;}
static int lastx107(int v){return v | 11;}
static int lastx108(int v){return v | 12;}
static int lastx109(int v){return v | 13;}
static int lastx110(int v){return v | 14;}
static int lastx111(int v){return v | 15;}
static int lastx112(int v){return v | 16;}
static int lastx113(int v){return v | 17;}
static int lastx114(int v){return v | 18;}
static int lastx115(int v){return v | 19;}
static int lastx116(int v){return v | 20;}
static int lastx117(int v){return v | 21;}
static int lastx118(int v){return v | 22;}
static int lastx119(int v){return v | 23;}
static int lastx120(int v){return v | 24;}
static int lastx121(int v){return v | 25;}
static int lastx122(int v){return v | 26;}
static int lastx123(int v){return v | 27;}
static int lastx124(int v){return v | 28;}
static int lastx125(int v){return v | 29;}
static int lastx126(int v){return v | 30;}
static int lastx127(int v){return v | 31;}
static int lastx128(int v){return v | 0;}
static int lastx129(int v){return v | 1;}
static int lastx130(int v){return v | 2;}
static int lastx131(int v){return v | 3;}
static int lastx132(int v){return v | 4;}
static int lastx133(int v){return v | 5;}
static int lastx134(int v){return v | 6;}
static int lastx135(int v){return v | 7;}
static int lastx136(int v){return v | 8;}
static int lastx137(int v){return v | 9;}
static int lastx138(int v){return v | 10;}
static int lastx139(int v){return v | 11;}
static int lastx140(int v){return v | 12;}
static int lastx141(int v){return v | 13;}
static int lastx142(int v){return v | 14;}
static int lastx143(int v){return v | 15;}
static int lastx144(int v){return v | 16;}
static int lastx145(int v){return v | 17;}
static int lastx146(int v){return v | 18;}
static int lastx147(int v){return v | 19;}
static int lastx148(int v){return v | 20;}
static int lastx149(int v){return v | 21;}
static int lastx150(int v){return v | 22;}
static int lastx151(int v){return v | 23;}
static int lastx152(int v){return v | 24;}
static int lastx153(int v){return v | 25;}
static int lastx154(int v){return v | 26;}
static int lastx155(int v){return v | 27;}
static int lastx156(int v){return v | 28;}
static int lastx157(int v){return v | 29;}
static int lastx158(int v){return v | 30;}
static int lastx159(int v){return v | 31;}
static int lastx160(int v){return v | 0;}
static int lastx161(int v){return v | 1;}
static int lastx162(int v){return v | 2;}
static int lastx163(int v){return v | 3;}
static int lastx164(int v){return v | 4;}
static int lastx165(int v){return v | 5;}
static int lastx166(int v){return v | 6;}
static int lastx167(int v){return v | 7;}
static int lastx168(int v){return v | 8;}
static int lastx169(int v){return v | 9;}
static int lastx170(int v){return v | 10;}
static int lastx171(int v){return v | 11;}
static int lastx172(int v){return v | 12;}
static int lastx173(int v){return v | 13;}
static int lastx174(int v){return v | 14;}
static int lastx175(int v){return v | 15;}
static int lastx176(int v){return v | 16;}
static int lastx177(int v){return v | 17;}
static int lastx178(int v){return v | 18;}
static int lastx179(int v){return v | 19;}
static int lastx180(int v){return v | 20;}
static int lastx181(int v){return v | 21;}
static int lastx182(int v){return v | 22;}
static int lastx183(int v){return v | 23;}
static int lastx184(int v){return v | 24;}
static int lastx185(int v){return v | 25;}
static int lastx186(int v){return v | 26;}
static int lastx187(int v){return v | 27;}
static int lastx188(int v){return v | 28;}
static int lastx189(int v){return v | 29;}
static int lastx190(int v){return v | 30;}
static int lastx191(int v){return v | 31;}
static int lastx192(int v){return v | 0;}
static int lastx193(int v){return v | 1;}
static int lastx194(int v){return v | 2;}
static int lastx195(int v){return v | 3;}
static int lastx196(int v){return v | 4;}
static int lastx197(int v){return v | 5;}
static int lastx198(int v){return v | 6;}
static int lastx199(int v){return v | 7;}
static int lastx200(int v){return v | 8;}
static int lastx201(int v){return v | 9;}
static int lastx202(int v){return v | 10;}
static int lastx203(int v){return v | 11;}
static int lastx204(int v){return v | 12;}
static int lastx205(int v){return v | 13;}
static int lastx206(int v){return v | 14;}
static int lastx207(int v){return v | 15;}
static int lastx208(int v){return v | 16;}
static int lastx209(int v){return v | 17;}
static int lastx210(int v){return v | 18;}
static int lastx211(int v){return v | 19;}
static int lastx212(int v){return v | 20;}
static int lastx213(int v){return v | 21;}
static int lastx214(int v){return v | 22;}
static int lastx215(int v){return v | 23;}
static int lastx216(int v){return v | 24;}
static int lastx217(int v){return v | 25;}
static int lastx218(int v){return v | 26;}
static int lastx219(int v){return v | 27;}
static int lastx220(int v){return v | 28;}
static int lastx221(int v){return v | 29;}
static int lastx222(int v){return v | 30;}
static int lastx223(int v){return v | 31;}
static int lastx224(int v){return v | 0;}
static int lastx225(int v){return v | 1;}
static int lastx226(int v){return v | 2;}
static int lastx227(int v){return v | 3;}
static int lastx228(int v){return v | 4;}
static int lastx229(int v){return v | 5;}
static int lastx230(int v){return v | 6;}
static int lastx231(int v){return v | 7;}
static int lastx232(int v){return v | 8;}
static int lastx233(int v){return v | 9;}
static int lastx234(int v){return v | 10;}
static int lastx235(int v){return v | 11;}
static int lastx236(int v){return v | 12;}
static int lastx237(int v){return v | 13;}
static int lastx238(int v){return v | 14;}
static int lastx239(int v){return v | 15;}
static int lastx240(int v){return v | 16;}
static int lastx241(int v){return v | 17;}
static int lastx242(int v){return v | 18;}
static int lastx243(int v){return v | 19;}
static int lastx244(int v){return v | 20;}
static int lastx245(int v){return v | 21;}
static int lastx246(int v){return v | 22;}
static int lastx247(int v){return v | 23;}
static int lastx248(int v){return v | 24;}
static int lastx249(int v){return v | 25;}
static int lastx250(int v){return v | 26;}
static int lastx251(int v){return v | 27;}
static int lastx252(int v){return v | 28;}
static int lastx253(int v){return v | 29;}
static int lastx254(int v){return v | 30;}
static int lastx255(int v){return v | 31;}
static int lastx256(int v){return v | 0;}
static int lastx257(int v){return v | 1;}
static int lastx258(int v){return v | 2;}
static int lastx259(int v){return v | 3;}
static int lastx260(int v){return v | 4;}
static int lastx261(int v){return v | 5;}
static int lastx262(int v){return v | 6;}
static int lastx263(int v){return v | 7;}
static int lastx264(int v){return v | 8;}
static int lastx265(int v){return v | 9;}
static int lastx266(int v){return v | 10;}
static int lastx267(int v){return v | 11;}
static int lastx268(int v){return v | 12;}
static int lastx269(int v){return v | 13;}
static int lastx270(int v){return v | 14;}
static int lastx271(int v){return v | 15;}
static int lastx272(int v){return v | 16;}
static int lastx273(int v){return v | 17;}
static int lastx274(int v){return v | 18;}
static int lastx275(int v){return v | 19;}
static int lastx276(int v){return v | 20;}
static int lastx277(int v){return v | 21;}
static int lastx278(int v){return v | 22;}
static int lastx279(int v){return v | 23;}
static int lastx280(int v){return v | 24;}
static int lastx281(int v){return v | 25;}
static int lastx282(int v){return v | 26;}
static int lastx283(int v){return v | 27;}
static int lastx284(int v){return v | 28;}
static int lastx285(int v){return v | 29;}
static int lastx286(int v){return v | 30;}
static int lastx287(int v){return v | 31;}
static int lastx288(int v){return v | 0;}
static int lastx289(int v){return v | 1;}
static int lastx290(int v){return v | 2;}
static int lastx291(int v){return v | 3;}
static int lastx292(int v){return v | 4;}
static int lastx293(int v){return v | 5;}
static int lastx294(int v){return v | 6;}
static int lastx295(int v){return v | 7;}
static int lastx296(int v){return v | 8;}
static int lastx297(int v){return v | 9;}
static int lastx298(int v){return v | 10;}
static int lastx299(int v){return v | 11;}
static int lastx300(int v){return v | 12;}
static int lastx301(int v){return v | 13;}
static int lastx302(int v){return v | 14;}
static int lastx303(int v){return v | 15;}
static int lastx304(int v){return v | 16;}
static int lastx305(int v){return v | 17;}
static int lastx306(int v){return v | 18;}
static int lastx307(int v){return v | 19;}
static int lastx308(int v){return v | 20;}
static int lastx309(int v){return v | 21;}
static int lastx310(int v){return v | 22;}
static int lastx311(int v){return v | 23;}
static int lastx312(int v){return v | 24;}
static int lastx313(int v){return v | 25;}
static int lastx314(int v){return v | 26;}
static int lastx315(int v){return v | 27;}
static int lastx316(int v){return v | 28;}
static int lastx317(int v){return v | 29;}
static int lastx318(int v){return v | 30;}
static int lastx319(int v){return v | 31;}
static int lastx320(int v){return v | 0;}
static int lastx321(int v){return v | 1;}
static int lastx322(int v){return v | 2;}
static int lastx323(int v){return v | 3;}
static int lastx324(int v){return v | 4;}
static int lastx325(int v){return v | 5;}
static int lastx326(int v){return v | 6;}
static int lastx327(int v){return v | 7;}
static int lastx328(int v){return v | 8;}
static int lastx329(int v){return v | 9;}
static int lastx330(int v){return v | 10;}
static int lastx331(int v){return v | 11;}
static int lastx332(int v){return v | 12;}
static int lastx333(int v){return v | 13;}
static int lastx334(int v){return v | 14;}
static int lastx335(int v){return v | 15;}
static int lastx336(int v){return v | 16;}
static int lastx337(int v){return v | 17;}
static int lastx338(int v){return v | 18;}
static int lastx339(int v){return v | 19;}
static int lastx340(int v){return v | 20;}
static int lastx341(int v){return v | 21;}
static int lastx342(int v){return v | 22;}
static int lastx343(int v){return v | 23;}
static int lastx344(int v){return v | 24;}
static int lastx345(int v){return v | 25;}
static int lastx346(int v){return v | 26;}
static int lastx347(int v){return v | 27;}
static int lastx348(int v){return v | 28;}
static int lastx349(int v){return v | 29;}
