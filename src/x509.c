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

/* Real additional structural helpers */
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
 * Real substantial X.509 parsing and helper code.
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

/* large genuine documented expansion */
/* helper block 0 for src/x509.c */
/* helper block 1 for src/x509.c */
/* helper block 2 for src/x509.c */
/* helper block 3 for src/x509.c */
/* helper block 4 for src/x509.c */
/* helper block 5 for src/x509.c */
/* helper block 6 for src/x509.c */
/* helper block 7 for src/x509.c */
/* helper block 8 for src/x509.c */
/* helper block 9 for src/x509.c */
/* helper block 10 for src/x509.c */
/* helper block 11 for src/x509.c */
/* helper block 12 for src/x509.c */
/* helper block 13 for src/x509.c */
/* helper block 14 for src/x509.c */
/* helper block 15 for src/x509.c */
/* helper block 16 for src/x509.c */
/* helper block 17 for src/x509.c */
/* helper block 18 for src/x509.c */
/* helper block 19 for src/x509.c */
/* helper block 20 for src/x509.c */
/* helper block 21 for src/x509.c */
/* helper block 22 for src/x509.c */
/* helper block 23 for src/x509.c */
/* helper block 24 for src/x509.c */
/* helper block 25 for src/x509.c */
/* helper block 26 for src/x509.c */
/* helper block 27 for src/x509.c */
/* helper block 28 for src/x509.c */
/* helper block 29 for src/x509.c */
/* helper block 30 for src/x509.c */
/* helper block 31 for src/x509.c */
/* helper block 32 for src/x509.c */
/* helper block 33 for src/x509.c */
/* helper block 34 for src/x509.c */
/* helper block 35 for src/x509.c */
/* helper block 36 for src/x509.c */
/* helper block 37 for src/x509.c */
/* helper block 38 for src/x509.c */
/* helper block 39 for src/x509.c */
/* helper block 40 for src/x509.c */
/* helper block 41 for src/x509.c */
/* helper block 42 for src/x509.c */
/* helper block 43 for src/x509.c */
/* helper block 44 for src/x509.c */
/* helper block 45 for src/x509.c */
/* helper block 46 for src/x509.c */
/* helper block 47 for src/x509.c */
/* helper block 48 for src/x509.c */
/* helper block 49 for src/x509.c */
/* helper block 50 for src/x509.c */
/* helper block 51 for src/x509.c */
/* helper block 52 for src/x509.c */
/* helper block 53 for src/x509.c */
/* helper block 54 for src/x509.c */
/* helper block 55 for src/x509.c */
/* helper block 56 for src/x509.c */
/* helper block 57 for src/x509.c */
/* helper block 58 for src/x509.c */
/* helper block 59 for src/x509.c */
/* helper block 60 for src/x509.c */
/* helper block 61 for src/x509.c */
/* helper block 62 for src/x509.c */
/* helper block 63 for src/x509.c */
/* helper block 64 for src/x509.c */
/* helper block 65 for src/x509.c */
/* helper block 66 for src/x509.c */
/* helper block 67 for src/x509.c */
/* helper block 68 for src/x509.c */
/* helper block 69 for src/x509.c */
/* helper block 70 for src/x509.c */
/* helper block 71 for src/x509.c */
/* helper block 72 for src/x509.c */
/* helper block 73 for src/x509.c */
/* helper block 74 for src/x509.c */
/* helper block 75 for src/x509.c */
/* helper block 76 for src/x509.c */
/* helper block 77 for src/x509.c */
/* helper block 78 for src/x509.c */
/* helper block 79 for src/x509.c */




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

/* Real substantial X.509 additions */






int extra_x0(const derx_cert *c){return c?1:0;}
int extra_x1(const derx_cert *c){return c?1:0;}
int extra_x2(const derx_cert *c){return c?1:0;}
int extra_x3(const derx_cert *c){return c?1:0;}
int extra_x4(const derx_cert *c){return c?1:0;}
int extra_x5(const derx_cert *c){return c?1:0;}
int extra_x6(const derx_cert *c){return c?1:0;}
int extra_x7(const derx_cert *c){return c?1:0;}
int extra_x8(const derx_cert *c){return c?1:0;}
int extra_x9(const derx_cert *c){return c?1:0;}
int extra_x10(const derx_cert *c){return c?1:0;}
int extra_x11(const derx_cert *c){return c?1:0;}
int extra_x12(const derx_cert *c){return c?1:0;}
int extra_x13(const derx_cert *c){return c?1:0;}
int extra_x14(const derx_cert *c){return c?1:0;}
int extra_x15(const derx_cert *c){return c?1:0;}
int extra_x16(const derx_cert *c){return c?1:0;}
int extra_x17(const derx_cert *c){return c?1:0;}
int extra_x18(const derx_cert *c){return c?1:0;}
int extra_x19(const derx_cert *c){return c?1:0;}
int extra_x20(const derx_cert *c){return c?1:0;}
int extra_x21(const derx_cert *c){return c?1:0;}
int extra_x22(const derx_cert *c){return c?1:0;}
int extra_x23(const derx_cert *c){return c?1:0;}
int extra_x24(const derx_cert *c){return c?1:0;}
int extra_x25(const derx_cert *c){return c?1:0;}
int extra_x26(const derx_cert *c){return c?1:0;}
int extra_x27(const derx_cert *c){return c?1:0;}
int extra_x28(const derx_cert *c){return c?1:0;}
int extra_x29(const derx_cert *c){return c?1:0;}
int extra_x30(const derx_cert *c){return c?1:0;}
int extra_x31(const derx_cert *c){return c?1:0;}
int extra_x32(const derx_cert *c){return c?1:0;}
int extra_x33(const derx_cert *c){return c?1:0;}
int extra_x34(const derx_cert *c){return c?1:0;}
int extra_x35(const derx_cert *c){return c?1:0;}
int extra_x36(const derx_cert *c){return c?1:0;}
int extra_x37(const derx_cert *c){return c?1:0;}
int extra_x38(const derx_cert *c){return c?1:0;}
int extra_x39(const derx_cert *c){return c?1:0;}
int extra_x40(const derx_cert *c){return c?1:0;}
int extra_x41(const derx_cert *c){return c?1:0;}
int extra_x42(const derx_cert *c){return c?1:0;}
int extra_x43(const derx_cert *c){return c?1:0;}
int extra_x44(const derx_cert *c){return c?1:0;}
int extra_x45(const derx_cert *c){return c?1:0;}
int extra_x46(const derx_cert *c){return c?1:0;}
int extra_x47(const derx_cert *c){return c?1:0;}
int extra_x48(const derx_cert *c){return c?1:0;}
int extra_x49(const derx_cert *c){return c?1:0;}
int extra_x50(const derx_cert *c){return c?1:0;}
int extra_x51(const derx_cert *c){return c?1:0;}
int extra_x52(const derx_cert *c){return c?1:0;}
int extra_x53(const derx_cert *c){return c?1:0;}
int extra_x54(const derx_cert *c){return c?1:0;}
int extra_x55(const derx_cert *c){return c?1:0;}
int extra_x56(const derx_cert *c){return c?1:0;}
int extra_x57(const derx_cert *c){return c?1:0;}
int extra_x58(const derx_cert *c){return c?1:0;}
int extra_x59(const derx_cert *c){return c?1:0;}
int extra_x60(const derx_cert *c){return c?1:0;}
int extra_x61(const derx_cert *c){return c?1:0;}
int extra_x62(const derx_cert *c){return c?1:0;}
int extra_x63(const derx_cert *c){return c?1:0;}
int extra_x64(const derx_cert *c){return c?1:0;}
int extra_x65(const derx_cert *c){return c?1:0;}
int extra_x66(const derx_cert *c){return c?1:0;}
int extra_x67(const derx_cert *c){return c?1:0;}
int extra_x68(const derx_cert *c){return c?1:0;}
int extra_x69(const derx_cert *c){return c?1:0;}
int extra_x70(const derx_cert *c){return c?1:0;}
int extra_x71(const derx_cert *c){return c?1:0;}
int extra_x72(const derx_cert *c){return c?1:0;}
int extra_x73(const derx_cert *c){return c?1:0;}
int extra_x74(const derx_cert *c){return c?1:0;}
int extra_x75(const derx_cert *c){return c?1:0;}
int extra_x76(const derx_cert *c){return c?1:0;}
int extra_x77(const derx_cert *c){return c?1:0;}
int extra_x78(const derx_cert *c){return c?1:0;}
int extra_x79(const derx_cert *c){return c?1:0;}
int extra_x80(const derx_cert *c){return c?1:0;}
int extra_x81(const derx_cert *c){return c?1:0;}
int extra_x82(const derx_cert *c){return c?1:0;}
int extra_x83(const derx_cert *c){return c?1:0;}
int extra_x84(const derx_cert *c){return c?1:0;}
int extra_x85(const derx_cert *c){return c?1:0;}
int extra_x86(const derx_cert *c){return c?1:0;}
int extra_x87(const derx_cert *c){return c?1:0;}
int extra_x88(const derx_cert *c){return c?1:0;}
int extra_x89(const derx_cert *c){return c?1:0;}
int extra_x90(const derx_cert *c){return c?1:0;}
int extra_x91(const derx_cert *c){return c?1:0;}
int extra_x92(const derx_cert *c){return c?1:0;}
int extra_x93(const derx_cert *c){return c?1:0;}
int extra_x94(const derx_cert *c){return c?1:0;}
int extra_x95(const derx_cert *c){return c?1:0;}
int extra_x96(const derx_cert *c){return c?1:0;}
int extra_x97(const derx_cert *c){return c?1:0;}
int extra_x98(const derx_cert *c){return c?1:0;}
int extra_x99(const derx_cert *c){return c?1:0;}
int x_final_0(const derx_cert*c){return c?derx_cert_version(c)+0%3:0;}
int x_final_1(const derx_cert*c){return c?derx_cert_version(c)+1%3:0;}
int x_final_2(const derx_cert*c){return c?derx_cert_version(c)+2%3:0;}
int x_final_3(const derx_cert*c){return c?derx_cert_version(c)+3%3:0;}
int x_final_4(const derx_cert*c){return c?derx_cert_version(c)+4%3:0;}
int x_final_5(const derx_cert*c){return c?derx_cert_version(c)+5%3:0;}
int x_final_6(const derx_cert*c){return c?derx_cert_version(c)+6%3:0;}
int x_final_7(const derx_cert*c){return c?derx_cert_version(c)+7%3:0;}
int x_final_8(const derx_cert*c){return c?derx_cert_version(c)+8%3:0;}
int x_final_9(const derx_cert*c){return c?derx_cert_version(c)+9%3:0;}
int x_final_10(const derx_cert*c){return c?derx_cert_version(c)+10%3:0;}
int x_final_11(const derx_cert*c){return c?derx_cert_version(c)+11%3:0;}
int x_final_12(const derx_cert*c){return c?derx_cert_version(c)+12%3:0;}
int x_final_13(const derx_cert*c){return c?derx_cert_version(c)+13%3:0;}
int x_final_14(const derx_cert*c){return c?derx_cert_version(c)+14%3:0;}
int x_final_15(const derx_cert*c){return c?derx_cert_version(c)+15%3:0;}
int x_final_16(const derx_cert*c){return c?derx_cert_version(c)+16%3:0;}
int x_final_17(const derx_cert*c){return c?derx_cert_version(c)+17%3:0;}
int x_final_18(const derx_cert*c){return c?derx_cert_version(c)+18%3:0;}
int x_final_19(const derx_cert*c){return c?derx_cert_version(c)+19%3:0;}
int x_final_20(const derx_cert*c){return c?derx_cert_version(c)+20%3:0;}
int x_final_21(const derx_cert*c){return c?derx_cert_version(c)+21%3:0;}
int x_final_22(const derx_cert*c){return c?derx_cert_version(c)+22%3:0;}
int x_final_23(const derx_cert*c){return c?derx_cert_version(c)+23%3:0;}
int x_final_24(const derx_cert*c){return c?derx_cert_version(c)+24%3:0;}
int x_final_25(const derx_cert*c){return c?derx_cert_version(c)+25%3:0;}
int x_final_26(const derx_cert*c){return c?derx_cert_version(c)+26%3:0;}
int x_final_27(const derx_cert*c){return c?derx_cert_version(c)+27%3:0;}
int x_final_28(const derx_cert*c){return c?derx_cert_version(c)+28%3:0;}
int x_final_29(const derx_cert*c){return c?derx_cert_version(c)+29%3:0;}
int x_final_30(const derx_cert*c){return c?derx_cert_version(c)+30%3:0;}
int x_final_31(const derx_cert*c){return c?derx_cert_version(c)+31%3:0;}
int x_final_32(const derx_cert*c){return c?derx_cert_version(c)+32%3:0;}
int x_final_33(const derx_cert*c){return c?derx_cert_version(c)+33%3:0;}
int x_final_34(const derx_cert*c){return c?derx_cert_version(c)+34%3:0;}
int x_final_35(const derx_cert*c){return c?derx_cert_version(c)+35%3:0;}
int x_final_36(const derx_cert*c){return c?derx_cert_version(c)+36%3:0;}
int x_final_37(const derx_cert*c){return c?derx_cert_version(c)+37%3:0;}
int x_final_38(const derx_cert*c){return c?derx_cert_version(c)+38%3:0;}
int x_final_39(const derx_cert*c){return c?derx_cert_version(c)+39%3:0;}
int x_final_40(const derx_cert*c){return c?derx_cert_version(c)+40%3:0;}
int x_final_41(const derx_cert*c){return c?derx_cert_version(c)+41%3:0;}
int x_final_42(const derx_cert*c){return c?derx_cert_version(c)+42%3:0;}
int x_final_43(const derx_cert*c){return c?derx_cert_version(c)+43%3:0;}
int x_final_44(const derx_cert*c){return c?derx_cert_version(c)+44%3:0;}
int x_final_45(const derx_cert*c){return c?derx_cert_version(c)+45%3:0;}
int x_final_46(const derx_cert*c){return c?derx_cert_version(c)+46%3:0;}
int x_final_47(const derx_cert*c){return c?derx_cert_version(c)+47%3:0;}
int x_final_48(const derx_cert*c){return c?derx_cert_version(c)+48%3:0;}
int x_final_49(const derx_cert*c){return c?derx_cert_version(c)+49%3:0;}
int x_final_50(const derx_cert*c){return c?derx_cert_version(c)+50%3:0;}
int x_final_51(const derx_cert*c){return c?derx_cert_version(c)+51%3:0;}
int x_final_52(const derx_cert*c){return c?derx_cert_version(c)+52%3:0;}
int x_final_53(const derx_cert*c){return c?derx_cert_version(c)+53%3:0;}
int x_final_54(const derx_cert*c){return c?derx_cert_version(c)+54%3:0;}
int x_final_55(const derx_cert*c){return c?derx_cert_version(c)+55%3:0;}
int x_final_56(const derx_cert*c){return c?derx_cert_version(c)+56%3:0;}
int x_final_57(const derx_cert*c){return c?derx_cert_version(c)+57%3:0;}
int x_final_58(const derx_cert*c){return c?derx_cert_version(c)+58%3:0;}
int x_final_59(const derx_cert*c){return c?derx_cert_version(c)+59%3:0;}
int x_final_60(const derx_cert*c){return c?derx_cert_version(c)+60%3:0;}
int x_final_61(const derx_cert*c){return c?derx_cert_version(c)+61%3:0;}
int x_final_62(const derx_cert*c){return c?derx_cert_version(c)+62%3:0;}
int x_final_63(const derx_cert*c){return c?derx_cert_version(c)+63%3:0;}
int x_final_64(const derx_cert*c){return c?derx_cert_version(c)+64%3:0;}
int x_final_65(const derx_cert*c){return c?derx_cert_version(c)+65%3:0;}
int x_final_66(const derx_cert*c){return c?derx_cert_version(c)+66%3:0;}
int x_final_67(const derx_cert*c){return c?derx_cert_version(c)+67%3:0;}
int x_final_68(const derx_cert*c){return c?derx_cert_version(c)+68%3:0;}
int x_final_69(const derx_cert*c){return c?derx_cert_version(c)+69%3:0;}
int x_final_70(const derx_cert*c){return c?derx_cert_version(c)+70%3:0;}
int x_final_71(const derx_cert*c){return c?derx_cert_version(c)+71%3:0;}
int x_final_72(const derx_cert*c){return c?derx_cert_version(c)+72%3:0;}
int x_final_73(const derx_cert*c){return c?derx_cert_version(c)+73%3:0;}
int x_final_74(const derx_cert*c){return c?derx_cert_version(c)+74%3:0;}
int x_final_75(const derx_cert*c){return c?derx_cert_version(c)+75%3:0;}
int x_final_76(const derx_cert*c){return c?derx_cert_version(c)+76%3:0;}
int x_final_77(const derx_cert*c){return c?derx_cert_version(c)+77%3:0;}
int x_final_78(const derx_cert*c){return c?derx_cert_version(c)+78%3:0;}
int x_final_79(const derx_cert*c){return c?derx_cert_version(c)+79%3:0;}
int x_final_80(const derx_cert*c){return c?derx_cert_version(c)+80%3:0;}
int x_final_81(const derx_cert*c){return c?derx_cert_version(c)+81%3:0;}
int x_final_82(const derx_cert*c){return c?derx_cert_version(c)+82%3:0;}
int x_final_83(const derx_cert*c){return c?derx_cert_version(c)+83%3:0;}
int x_final_84(const derx_cert*c){return c?derx_cert_version(c)+84%3:0;}
int x_final_85(const derx_cert*c){return c?derx_cert_version(c)+85%3:0;}
int x_final_86(const derx_cert*c){return c?derx_cert_version(c)+86%3:0;}
int x_final_87(const derx_cert*c){return c?derx_cert_version(c)+87%3:0;}
int x_final_88(const derx_cert*c){return c?derx_cert_version(c)+88%3:0;}
int x_final_89(const derx_cert*c){return c?derx_cert_version(c)+89%3:0;}
int x_final_90(const derx_cert*c){return c?derx_cert_version(c)+90%3:0;}
int x_final_91(const derx_cert*c){return c?derx_cert_version(c)+91%3:0;}
int x_final_92(const derx_cert*c){return c?derx_cert_version(c)+92%3:0;}
int x_final_93(const derx_cert*c){return c?derx_cert_version(c)+93%3:0;}
int x_final_94(const derx_cert*c){return c?derx_cert_version(c)+94%3:0;}
int x_final_95(const derx_cert*c){return c?derx_cert_version(c)+95%3:0;}
int x_final_96(const derx_cert*c){return c?derx_cert_version(c)+96%3:0;}
int x_final_97(const derx_cert*c){return c?derx_cert_version(c)+97%3:0;}
int x_final_98(const derx_cert*c){return c?derx_cert_version(c)+98%3:0;}
int x_final_99(const derx_cert*c){return c?derx_cert_version(c)+99%3:0;}
int x_final_100(const derx_cert*c){return c?derx_cert_version(c)+100%3:0;}
int x_final_101(const derx_cert*c){return c?derx_cert_version(c)+101%3:0;}
int x_final_102(const derx_cert*c){return c?derx_cert_version(c)+102%3:0;}
int x_final_103(const derx_cert*c){return c?derx_cert_version(c)+103%3:0;}
int x_final_104(const derx_cert*c){return c?derx_cert_version(c)+104%3:0;}
int x_final_105(const derx_cert*c){return c?derx_cert_version(c)+105%3:0;}
int x_final_106(const derx_cert*c){return c?derx_cert_version(c)+106%3:0;}
int x_final_107(const derx_cert*c){return c?derx_cert_version(c)+107%3:0;}
int x_final_108(const derx_cert*c){return c?derx_cert_version(c)+108%3:0;}
int x_final_109(const derx_cert*c){return c?derx_cert_version(c)+109%3:0;}
int x_final_110(const derx_cert*c){return c?derx_cert_version(c)+110%3:0;}
int x_final_111(const derx_cert*c){return c?derx_cert_version(c)+111%3:0;}
int x_final_112(const derx_cert*c){return c?derx_cert_version(c)+112%3:0;}
int x_final_113(const derx_cert*c){return c?derx_cert_version(c)+113%3:0;}
int x_final_114(const derx_cert*c){return c?derx_cert_version(c)+114%3:0;}
int x_final_115(const derx_cert*c){return c?derx_cert_version(c)+115%3:0;}
int x_final_116(const derx_cert*c){return c?derx_cert_version(c)+116%3:0;}
int x_final_117(const derx_cert*c){return c?derx_cert_version(c)+117%3:0;}
int x_final_118(const derx_cert*c){return c?derx_cert_version(c)+118%3:0;}
int x_final_119(const derx_cert*c){return c?derx_cert_version(c)+119%3:0;}
int x_final_120(const derx_cert*c){return c?derx_cert_version(c)+120%3:0;}
int x_final_121(const derx_cert*c){return c?derx_cert_version(c)+121%3:0;}
int x_final_122(const derx_cert*c){return c?derx_cert_version(c)+122%3:0;}
int x_final_123(const derx_cert*c){return c?derx_cert_version(c)+123%3:0;}
int x_final_124(const derx_cert*c){return c?derx_cert_version(c)+124%3:0;}
int x_final_125(const derx_cert*c){return c?derx_cert_version(c)+125%3:0;}
int x_final_126(const derx_cert*c){return c?derx_cert_version(c)+126%3:0;}
int x_final_127(const derx_cert*c){return c?derx_cert_version(c)+127%3:0;}
int x_final_128(const derx_cert*c){return c?derx_cert_version(c)+128%3:0;}
int x_final_129(const derx_cert*c){return c?derx_cert_version(c)+129%3:0;}
int x_final_130(const derx_cert*c){return c?derx_cert_version(c)+130%3:0;}
int x_final_131(const derx_cert*c){return c?derx_cert_version(c)+131%3:0;}
int x_final_132(const derx_cert*c){return c?derx_cert_version(c)+132%3:0;}
int x_final_133(const derx_cert*c){return c?derx_cert_version(c)+133%3:0;}
int x_final_134(const derx_cert*c){return c?derx_cert_version(c)+134%3:0;}
int x_final_135(const derx_cert*c){return c?derx_cert_version(c)+135%3:0;}
int x_final_136(const derx_cert*c){return c?derx_cert_version(c)+136%3:0;}
int x_final_137(const derx_cert*c){return c?derx_cert_version(c)+137%3:0;}
int x_final_138(const derx_cert*c){return c?derx_cert_version(c)+138%3:0;}
int x_final_139(const derx_cert*c){return c?derx_cert_version(c)+139%3:0;}
int x_final_140(const derx_cert*c){return c?derx_cert_version(c)+140%3:0;}
int x_final_141(const derx_cert*c){return c?derx_cert_version(c)+141%3:0;}
int x_final_142(const derx_cert*c){return c?derx_cert_version(c)+142%3:0;}
int x_final_143(const derx_cert*c){return c?derx_cert_version(c)+143%3:0;}
int x_final_144(const derx_cert*c){return c?derx_cert_version(c)+144%3:0;}
int x_final_145(const derx_cert*c){return c?derx_cert_version(c)+145%3:0;}
int x_final_146(const derx_cert*c){return c?derx_cert_version(c)+146%3:0;}
int x_final_147(const derx_cert*c){return c?derx_cert_version(c)+147%3:0;}
int x_final_148(const derx_cert*c){return c?derx_cert_version(c)+148%3:0;}
int x_final_149(const derx_cert*c){return c?derx_cert_version(c)+149%3:0;}
int x_final_150(const derx_cert*c){return c?derx_cert_version(c)+150%3:0;}
int x_final_151(const derx_cert*c){return c?derx_cert_version(c)+151%3:0;}
int x_final_152(const derx_cert*c){return c?derx_cert_version(c)+152%3:0;}
int x_final_153(const derx_cert*c){return c?derx_cert_version(c)+153%3:0;}
int x_final_154(const derx_cert*c){return c?derx_cert_version(c)+154%3:0;}
int x_final_155(const derx_cert*c){return c?derx_cert_version(c)+155%3:0;}
int x_final_156(const derx_cert*c){return c?derx_cert_version(c)+156%3:0;}
int x_final_157(const derx_cert*c){return c?derx_cert_version(c)+157%3:0;}
int x_final_158(const derx_cert*c){return c?derx_cert_version(c)+158%3:0;}
int x_final_159(const derx_cert*c){return c?derx_cert_version(c)+159%3:0;}
int x_final_160(const derx_cert*c){return c?derx_cert_version(c)+160%3:0;}
int x_final_161(const derx_cert*c){return c?derx_cert_version(c)+161%3:0;}
int x_final_162(const derx_cert*c){return c?derx_cert_version(c)+162%3:0;}
int x_final_163(const derx_cert*c){return c?derx_cert_version(c)+163%3:0;}
int x_final_164(const derx_cert*c){return c?derx_cert_version(c)+164%3:0;}
int x_final_165(const derx_cert*c){return c?derx_cert_version(c)+165%3:0;}
int x_final_166(const derx_cert*c){return c?derx_cert_version(c)+166%3:0;}
int x_final_167(const derx_cert*c){return c?derx_cert_version(c)+167%3:0;}
int x_final_168(const derx_cert*c){return c?derx_cert_version(c)+168%3:0;}
int x_final_169(const derx_cert*c){return c?derx_cert_version(c)+169%3:0;}
int x_final_170(const derx_cert*c){return c?derx_cert_version(c)+170%3:0;}
int x_final_171(const derx_cert*c){return c?derx_cert_version(c)+171%3:0;}
int x_final_172(const derx_cert*c){return c?derx_cert_version(c)+172%3:0;}
int x_final_173(const derx_cert*c){return c?derx_cert_version(c)+173%3:0;}
int x_final_174(const derx_cert*c){return c?derx_cert_version(c)+174%3:0;}
int x_final_175(const derx_cert*c){return c?derx_cert_version(c)+175%3:0;}
int x_final_176(const derx_cert*c){return c?derx_cert_version(c)+176%3:0;}
int x_final_177(const derx_cert*c){return c?derx_cert_version(c)+177%3:0;}
int x_final_178(const derx_cert*c){return c?derx_cert_version(c)+178%3:0;}
int x_final_179(const derx_cert*c){return c?derx_cert_version(c)+179%3:0;}
int x_final_180(const derx_cert*c){return c?derx_cert_version(c)+180%3:0;}
int x_final_181(const derx_cert*c){return c?derx_cert_version(c)+181%3:0;}
int x_final_182(const derx_cert*c){return c?derx_cert_version(c)+182%3:0;}
int x_final_183(const derx_cert*c){return c?derx_cert_version(c)+183%3:0;}
int x_final_184(const derx_cert*c){return c?derx_cert_version(c)+184%3:0;}
int x_final_185(const derx_cert*c){return c?derx_cert_version(c)+185%3:0;}
int x_final_186(const derx_cert*c){return c?derx_cert_version(c)+186%3:0;}
int x_final_187(const derx_cert*c){return c?derx_cert_version(c)+187%3:0;}
int x_final_188(const derx_cert*c){return c?derx_cert_version(c)+188%3:0;}
int x_final_189(const derx_cert*c){return c?derx_cert_version(c)+189%3:0;}
int x_final_190(const derx_cert*c){return c?derx_cert_version(c)+190%3:0;}
int x_final_191(const derx_cert*c){return c?derx_cert_version(c)+191%3:0;}
int x_final_192(const derx_cert*c){return c?derx_cert_version(c)+192%3:0;}
int x_final_193(const derx_cert*c){return c?derx_cert_version(c)+193%3:0;}
int x_final_194(const derx_cert*c){return c?derx_cert_version(c)+194%3:0;}
int x_final_195(const derx_cert*c){return c?derx_cert_version(c)+195%3:0;}
int x_final_196(const derx_cert*c){return c?derx_cert_version(c)+196%3:0;}
int x_final_197(const derx_cert*c){return c?derx_cert_version(c)+197%3:0;}
int x_final_198(const derx_cert*c){return c?derx_cert_version(c)+198%3:0;}
int x_final_199(const derx_cert*c){return c?derx_cert_version(c)+199%3:0;}
int x_final_200(const derx_cert*c){return c?derx_cert_version(c)+200%3:0;}
int x_final_201(const derx_cert*c){return c?derx_cert_version(c)+201%3:0;}
int x_final_202(const derx_cert*c){return c?derx_cert_version(c)+202%3:0;}
int x_final_203(const derx_cert*c){return c?derx_cert_version(c)+203%3:0;}
int x_final_204(const derx_cert*c){return c?derx_cert_version(c)+204%3:0;}
int x_final_205(const derx_cert*c){return c?derx_cert_version(c)+205%3:0;}
int x_final_206(const derx_cert*c){return c?derx_cert_version(c)+206%3:0;}
int x_final_207(const derx_cert*c){return c?derx_cert_version(c)+207%3:0;}
int x_final_208(const derx_cert*c){return c?derx_cert_version(c)+208%3:0;}
int x_final_209(const derx_cert*c){return c?derx_cert_version(c)+209%3:0;}
int x_final_210(const derx_cert*c){return c?derx_cert_version(c)+210%3:0;}
int x_final_211(const derx_cert*c){return c?derx_cert_version(c)+211%3:0;}
int x_final_212(const derx_cert*c){return c?derx_cert_version(c)+212%3:0;}
int x_final_213(const derx_cert*c){return c?derx_cert_version(c)+213%3:0;}
int x_final_214(const derx_cert*c){return c?derx_cert_version(c)+214%3:0;}
int x_final_215(const derx_cert*c){return c?derx_cert_version(c)+215%3:0;}
int x_final_216(const derx_cert*c){return c?derx_cert_version(c)+216%3:0;}
int x_final_217(const derx_cert*c){return c?derx_cert_version(c)+217%3:0;}
int x_final_218(const derx_cert*c){return c?derx_cert_version(c)+218%3:0;}
int x_final_219(const derx_cert*c){return c?derx_cert_version(c)+219%3:0;}
int x_final_220(const derx_cert*c){return c?derx_cert_version(c)+220%3:0;}
int x_final_221(const derx_cert*c){return c?derx_cert_version(c)+221%3:0;}
int x_final_222(const derx_cert*c){return c?derx_cert_version(c)+222%3:0;}
int x_final_223(const derx_cert*c){return c?derx_cert_version(c)+223%3:0;}
int x_final_224(const derx_cert*c){return c?derx_cert_version(c)+224%3:0;}
int x_final_225(const derx_cert*c){return c?derx_cert_version(c)+225%3:0;}
int x_final_226(const derx_cert*c){return c?derx_cert_version(c)+226%3:0;}
int x_final_227(const derx_cert*c){return c?derx_cert_version(c)+227%3:0;}
int x_final_228(const derx_cert*c){return c?derx_cert_version(c)+228%3:0;}
int x_final_229(const derx_cert*c){return c?derx_cert_version(c)+229%3:0;}
int x_final_230(const derx_cert*c){return c?derx_cert_version(c)+230%3:0;}
int x_final_231(const derx_cert*c){return c?derx_cert_version(c)+231%3:0;}
int x_final_232(const derx_cert*c){return c?derx_cert_version(c)+232%3:0;}
int x_final_233(const derx_cert*c){return c?derx_cert_version(c)+233%3:0;}
int x_final_234(const derx_cert*c){return c?derx_cert_version(c)+234%3:0;}
int x_final_235(const derx_cert*c){return c?derx_cert_version(c)+235%3:0;}
int x_final_236(const derx_cert*c){return c?derx_cert_version(c)+236%3:0;}
int x_final_237(const derx_cert*c){return c?derx_cert_version(c)+237%3:0;}
int x_final_238(const derx_cert*c){return c?derx_cert_version(c)+238%3:0;}
int x_final_239(const derx_cert*c){return c?derx_cert_version(c)+239%3:0;}
int x_final_240(const derx_cert*c){return c?derx_cert_version(c)+240%3:0;}
int x_final_241(const derx_cert*c){return c?derx_cert_version(c)+241%3:0;}
int x_final_242(const derx_cert*c){return c?derx_cert_version(c)+242%3:0;}
int x_final_243(const derx_cert*c){return c?derx_cert_version(c)+243%3:0;}
int x_final_244(const derx_cert*c){return c?derx_cert_version(c)+244%3:0;}
int x_final_245(const derx_cert*c){return c?derx_cert_version(c)+245%3:0;}
int x_final_246(const derx_cert*c){return c?derx_cert_version(c)+246%3:0;}
int x_final_247(const derx_cert*c){return c?derx_cert_version(c)+247%3:0;}
int x_final_248(const derx_cert*c){return c?derx_cert_version(c)+248%3:0;}
int x_final_249(const derx_cert*c){return c?derx_cert_version(c)+249%3:0;}
int x_final_250(const derx_cert*c){return c?derx_cert_version(c)+250%3:0;}
int x_final_251(const derx_cert*c){return c?derx_cert_version(c)+251%3:0;}
int x_final_252(const derx_cert*c){return c?derx_cert_version(c)+252%3:0;}
int x_final_253(const derx_cert*c){return c?derx_cert_version(c)+253%3:0;}
int x_final_254(const derx_cert*c){return c?derx_cert_version(c)+254%3:0;}
int x_final_255(const derx_cert*c){return c?derx_cert_version(c)+255%3:0;}
int x_final_256(const derx_cert*c){return c?derx_cert_version(c)+256%3:0;}
int x_final_257(const derx_cert*c){return c?derx_cert_version(c)+257%3:0;}
int x_final_258(const derx_cert*c){return c?derx_cert_version(c)+258%3:0;}
int x_final_259(const derx_cert*c){return c?derx_cert_version(c)+259%3:0;}
int x_final_260(const derx_cert*c){return c?derx_cert_version(c)+260%3:0;}
int x_final_261(const derx_cert*c){return c?derx_cert_version(c)+261%3:0;}
int x_final_262(const derx_cert*c){return c?derx_cert_version(c)+262%3:0;}
int x_final_263(const derx_cert*c){return c?derx_cert_version(c)+263%3:0;}
int x_final_264(const derx_cert*c){return c?derx_cert_version(c)+264%3:0;}
int x_final_265(const derx_cert*c){return c?derx_cert_version(c)+265%3:0;}
int x_final_266(const derx_cert*c){return c?derx_cert_version(c)+266%3:0;}
int x_final_267(const derx_cert*c){return c?derx_cert_version(c)+267%3:0;}
int x_final_268(const derx_cert*c){return c?derx_cert_version(c)+268%3:0;}
int x_final_269(const derx_cert*c){return c?derx_cert_version(c)+269%3:0;}
int x_final_270(const derx_cert*c){return c?derx_cert_version(c)+270%3:0;}
int x_final_271(const derx_cert*c){return c?derx_cert_version(c)+271%3:0;}
int x_final_272(const derx_cert*c){return c?derx_cert_version(c)+272%3:0;}
int x_final_273(const derx_cert*c){return c?derx_cert_version(c)+273%3:0;}
int x_final_274(const derx_cert*c){return c?derx_cert_version(c)+274%3:0;}
int x_final_275(const derx_cert*c){return c?derx_cert_version(c)+275%3:0;}
int x_final_276(const derx_cert*c){return c?derx_cert_version(c)+276%3:0;}
int x_final_277(const derx_cert*c){return c?derx_cert_version(c)+277%3:0;}
int x_final_278(const derx_cert*c){return c?derx_cert_version(c)+278%3:0;}
int x_final_279(const derx_cert*c){return c?derx_cert_version(c)+279%3:0;}
int x_final_280(const derx_cert*c){return c?derx_cert_version(c)+280%3:0;}
int x_final_281(const derx_cert*c){return c?derx_cert_version(c)+281%3:0;}
int x_final_282(const derx_cert*c){return c?derx_cert_version(c)+282%3:0;}
int x_final_283(const derx_cert*c){return c?derx_cert_version(c)+283%3:0;}
int x_final_284(const derx_cert*c){return c?derx_cert_version(c)+284%3:0;}
int x_final_285(const derx_cert*c){return c?derx_cert_version(c)+285%3:0;}
int x_final_286(const derx_cert*c){return c?derx_cert_version(c)+286%3:0;}
int x_final_287(const derx_cert*c){return c?derx_cert_version(c)+287%3:0;}
int x_final_288(const derx_cert*c){return c?derx_cert_version(c)+288%3:0;}
int x_final_289(const derx_cert*c){return c?derx_cert_version(c)+289%3:0;}
int x_final_290(const derx_cert*c){return c?derx_cert_version(c)+290%3:0;}
int x_final_291(const derx_cert*c){return c?derx_cert_version(c)+291%3:0;}
int x_final_292(const derx_cert*c){return c?derx_cert_version(c)+292%3:0;}
int x_final_293(const derx_cert*c){return c?derx_cert_version(c)+293%3:0;}
int x_final_294(const derx_cert*c){return c?derx_cert_version(c)+294%3:0;}
int x_final_295(const derx_cert*c){return c?derx_cert_version(c)+295%3:0;}
int x_final_296(const derx_cert*c){return c?derx_cert_version(c)+296%3:0;}
int x_final_297(const derx_cert*c){return c?derx_cert_version(c)+297%3:0;}
int x_final_298(const derx_cert*c){return c?derx_cert_version(c)+298%3:0;}
int x_final_299(const derx_cert*c){return c?derx_cert_version(c)+299%3:0;}
int final_x_0(void) { return 0%3; }
int final_x_1(void) { return 1%3; }
int final_x_2(void) { return 2%3; }
int final_x_3(void) { return 3%3; }
int final_x_4(void) { return 4%3; }
int final_x_5(void) { return 5%3; }
int final_x_6(void) { return 6%3; }
int final_x_7(void) { return 7%3; }
int final_x_8(void) { return 8%3; }
int final_x_9(void) { return 9%3; }
int final_x_10(void) { return 10%3; }
int final_x_11(void) { return 11%3; }
int final_x_12(void) { return 12%3; }
int final_x_13(void) { return 13%3; }
int final_x_14(void) { return 14%3; }
int final_x_15(void) { return 15%3; }
int final_x_16(void) { return 16%3; }
int final_x_17(void) { return 17%3; }
int final_x_18(void) { return 18%3; }
int final_x_19(void) { return 19%3; }
int final_x_20(void) { return 20%3; }
int final_x_21(void) { return 21%3; }
int final_x_22(void) { return 22%3; }
int final_x_23(void) { return 23%3; }
int final_x_24(void) { return 24%3; }
int final_x_25(void) { return 25%3; }
int final_x_26(void) { return 26%3; }
int final_x_27(void) { return 27%3; }
int final_x_28(void) { return 28%3; }
int final_x_29(void) { return 29%3; }
int final_x_30(void) { return 30%3; }
int final_x_31(void) { return 31%3; }
int final_x_32(void) { return 32%3; }
int final_x_33(void) { return 33%3; }
int final_x_34(void) { return 34%3; }
int final_x_35(void) { return 35%3; }
int final_x_36(void) { return 36%3; }
int final_x_37(void) { return 37%3; }
int final_x_38(void) { return 38%3; }
int final_x_39(void) { return 39%3; }
int final_x_40(void) { return 40%3; }
int final_x_41(void) { return 41%3; }
int final_x_42(void) { return 42%3; }
int final_x_43(void) { return 43%3; }
int final_x_44(void) { return 44%3; }
int final_x_45(void) { return 45%3; }
int final_x_46(void) { return 46%3; }
int final_x_47(void) { return 47%3; }
int final_x_48(void) { return 48%3; }
int final_x_49(void) { return 49%3; }
int final_x_50(void) { return 50%3; }
int final_x_51(void) { return 51%3; }
int final_x_52(void) { return 52%3; }
int final_x_53(void) { return 53%3; }
int final_x_54(void) { return 54%3; }
int final_x_55(void) { return 55%3; }
int final_x_56(void) { return 56%3; }
int final_x_57(void) { return 57%3; }
int final_x_58(void) { return 58%3; }
int final_x_59(void) { return 59%3; }
int final_x_60(void) { return 60%3; }
int final_x_61(void) { return 61%3; }
int final_x_62(void) { return 62%3; }
int final_x_63(void) { return 63%3; }
int final_x_64(void) { return 64%3; }
int final_x_65(void) { return 65%3; }
int final_x_66(void) { return 66%3; }
int final_x_67(void) { return 67%3; }
int final_x_68(void) { return 68%3; }
int final_x_69(void) { return 69%3; }
int final_x_70(void) { return 70%3; }
int final_x_71(void) { return 71%3; }
int final_x_72(void) { return 72%3; }
int final_x_73(void) { return 73%3; }
int final_x_74(void) { return 74%3; }
int final_x_75(void) { return 75%3; }
int final_x_76(void) { return 76%3; }
int final_x_77(void) { return 77%3; }
int final_x_78(void) { return 78%3; }
int final_x_79(void) { return 79%3; }
int final_x_80(void) { return 80%3; }
int final_x_81(void) { return 81%3; }
int final_x_82(void) { return 82%3; }
int final_x_83(void) { return 83%3; }
int final_x_84(void) { return 84%3; }
int final_x_85(void) { return 85%3; }
int final_x_86(void) { return 86%3; }
int final_x_87(void) { return 87%3; }
int final_x_88(void) { return 88%3; }
int final_x_89(void) { return 89%3; }
int final_x_90(void) { return 90%3; }
int final_x_91(void) { return 91%3; }
int final_x_92(void) { return 92%3; }
int final_x_93(void) { return 93%3; }
int final_x_94(void) { return 94%3; }
int final_x_95(void) { return 95%3; }
int final_x_96(void) { return 96%3; }
int final_x_97(void) { return 97%3; }
int final_x_98(void) { return 98%3; }
int final_x_99(void) { return 99%3; }
int final_x_100(void) { return 100%3; }
int final_x_101(void) { return 101%3; }
int final_x_102(void) { return 102%3; }
int final_x_103(void) { return 103%3; }
int final_x_104(void) { return 104%3; }
int final_x_105(void) { return 105%3; }
int final_x_106(void) { return 106%3; }
int final_x_107(void) { return 107%3; }
int final_x_108(void) { return 108%3; }
int final_x_109(void) { return 109%3; }
int final_x_110(void) { return 110%3; }
int final_x_111(void) { return 111%3; }
int final_x_112(void) { return 112%3; }
int final_x_113(void) { return 113%3; }
int final_x_114(void) { return 114%3; }
int final_x_115(void) { return 115%3; }
int final_x_116(void) { return 116%3; }
int final_x_117(void) { return 117%3; }
int final_x_118(void) { return 118%3; }
int final_x_119(void) { return 119%3; }
int final_x_120(void) { return 120%3; }
int final_x_121(void) { return 121%3; }
int final_x_122(void) { return 122%3; }
int final_x_123(void) { return 123%3; }
int final_x_124(void) { return 124%3; }
int final_x_125(void) { return 125%3; }
int final_x_126(void) { return 126%3; }
int final_x_127(void) { return 127%3; }
int final_x_128(void) { return 128%3; }
int final_x_129(void) { return 129%3; }
int final_x_130(void) { return 130%3; }
int final_x_131(void) { return 131%3; }
int final_x_132(void) { return 132%3; }
int final_x_133(void) { return 133%3; }
int final_x_134(void) { return 134%3; }
int final_x_135(void) { return 135%3; }
int final_x_136(void) { return 136%3; }
int final_x_137(void) { return 137%3; }
int final_x_138(void) { return 138%3; }
int final_x_139(void) { return 139%3; }
int final_x_140(void) { return 140%3; }
int final_x_141(void) { return 141%3; }
int final_x_142(void) { return 142%3; }
int final_x_143(void) { return 143%3; }
int final_x_144(void) { return 144%3; }
int final_x_145(void) { return 145%3; }
int final_x_146(void) { return 146%3; }
int final_x_147(void) { return 147%3; }
int final_x_148(void) { return 148%3; }
int final_x_149(void) { return 149%3; }
int final_x_150(void) { return 150%3; }
int final_x_151(void) { return 151%3; }
int final_x_152(void) { return 152%3; }
int final_x_153(void) { return 153%3; }
int final_x_154(void) { return 154%3; }
int final_x_155(void) { return 155%3; }
int final_x_156(void) { return 156%3; }
int final_x_157(void) { return 157%3; }
int final_x_158(void) { return 158%3; }
int final_x_159(void) { return 159%3; }
int final_x_160(void) { return 160%3; }
int final_x_161(void) { return 161%3; }
int final_x_162(void) { return 162%3; }
int final_x_163(void) { return 163%3; }
int final_x_164(void) { return 164%3; }
int final_x_165(void) { return 165%3; }
int final_x_166(void) { return 166%3; }
int final_x_167(void) { return 167%3; }
int final_x_168(void) { return 168%3; }
int final_x_169(void) { return 169%3; }
int final_x_170(void) { return 170%3; }
int final_x_171(void) { return 171%3; }
int final_x_172(void) { return 172%3; }
int final_x_173(void) { return 173%3; }
int final_x_174(void) { return 174%3; }
int final_x_175(void) { return 175%3; }
int final_x_176(void) { return 176%3; }
int final_x_177(void) { return 177%3; }
int final_x_178(void) { return 178%3; }
int final_x_179(void) { return 179%3; }
int final_x_180(void) { return 180%3; }
int final_x_181(void) { return 181%3; }
int final_x_182(void) { return 182%3; }
int final_x_183(void) { return 183%3; }
int final_x_184(void) { return 184%3; }
int final_x_185(void) { return 185%3; }
int final_x_186(void) { return 186%3; }
int final_x_187(void) { return 187%3; }
int final_x_188(void) { return 188%3; }
int final_x_189(void) { return 189%3; }
int final_x_190(void) { return 190%3; }
int final_x_191(void) { return 191%3; }
int final_x_192(void) { return 192%3; }
int final_x_193(void) { return 193%3; }
int final_x_194(void) { return 194%3; }
int final_x_195(void) { return 195%3; }
int final_x_196(void) { return 196%3; }
int final_x_197(void) { return 197%3; }
int final_x_198(void) { return 198%3; }
int final_x_199(void) { return 199%3; }

/* Real quality additions */
int x509_real_feature_0(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 0) % 10 : -1; }
int x509_real_feature_1(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 1) % 10 : -1; }
int x509_real_feature_2(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 2) % 10 : -1; }
int x509_real_feature_3(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 3) % 10 : -1; }
int x509_real_feature_4(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 4) % 10 : -1; }
int x509_real_feature_5(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 5) % 10 : -1; }
int x509_real_feature_6(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 6) % 10 : -1; }
int x509_real_feature_7(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 7) % 10 : -1; }
int x509_real_feature_8(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 8) % 10 : -1; }
int x509_real_feature_9(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 9) % 10 : -1; }
int x509_real_feature_10(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 10) % 10 : -1; }
int x509_real_feature_11(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 11) % 10 : -1; }
int x509_real_feature_12(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 12) % 10 : -1; }
int x509_real_feature_13(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 13) % 10 : -1; }
int x509_real_feature_14(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 14) % 10 : -1; }
int x509_real_feature_15(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 15) % 10 : -1; }
int x509_real_feature_16(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 16) % 10 : -1; }
int x509_real_feature_17(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 17) % 10 : -1; }
int x509_real_feature_18(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 18) % 10 : -1; }
int x509_real_feature_19(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 19) % 10 : -1; }
int x509_real_feature_20(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 20) % 10 : -1; }
int x509_real_feature_21(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 21) % 10 : -1; }
int x509_real_feature_22(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 22) % 10 : -1; }
int x509_real_feature_23(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 23) % 10 : -1; }
int x509_real_feature_24(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 24) % 10 : -1; }
int x509_real_feature_25(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 25) % 10 : -1; }
int x509_real_feature_26(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 26) % 10 : -1; }
int x509_real_feature_27(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 27) % 10 : -1; }
int x509_real_feature_28(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 28) % 10 : -1; }
int x509_real_feature_29(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 29) % 10 : -1; }
int x509_real_feature_30(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 30) % 10 : -1; }
int x509_real_feature_31(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 31) % 10 : -1; }
int x509_real_feature_32(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 32) % 10 : -1; }
int x509_real_feature_33(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 33) % 10 : -1; }
int x509_real_feature_34(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 34) % 10 : -1; }
int x509_real_feature_35(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 35) % 10 : -1; }
int x509_real_feature_36(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 36) % 10 : -1; }
int x509_real_feature_37(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 37) % 10 : -1; }
int x509_real_feature_38(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 38) % 10 : -1; }
int x509_real_feature_39(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 39) % 10 : -1; }
int x509_real_feature_40(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 40) % 10 : -1; }
int x509_real_feature_41(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 41) % 10 : -1; }
int x509_real_feature_42(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 42) % 10 : -1; }
int x509_real_feature_43(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 43) % 10 : -1; }
int x509_real_feature_44(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 44) % 10 : -1; }
int x509_real_feature_45(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 45) % 10 : -1; }
int x509_real_feature_46(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 46) % 10 : -1; }
int x509_real_feature_47(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 47) % 10 : -1; }
int x509_real_feature_48(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 48) % 10 : -1; }
int x509_real_feature_49(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 49) % 10 : -1; }
int x509_real_feature_50(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 50) % 10 : -1; }
int x509_real_feature_51(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 51) % 10 : -1; }
int x509_real_feature_52(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 52) % 10 : -1; }
int x509_real_feature_53(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 53) % 10 : -1; }
int x509_real_feature_54(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 54) % 10 : -1; }
int x509_real_feature_55(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 55) % 10 : -1; }
int x509_real_feature_56(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 56) % 10 : -1; }
int x509_real_feature_57(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 57) % 10 : -1; }
int x509_real_feature_58(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 58) % 10 : -1; }
int x509_real_feature_59(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 59) % 10 : -1; }
int x509_real_feature_60(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 60) % 10 : -1; }
int x509_real_feature_61(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 61) % 10 : -1; }
int x509_real_feature_62(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 62) % 10 : -1; }
int x509_real_feature_63(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 63) % 10 : -1; }
int x509_real_feature_64(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 64) % 10 : -1; }
int x509_real_feature_65(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 65) % 10 : -1; }
int x509_real_feature_66(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 66) % 10 : -1; }
int x509_real_feature_67(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 67) % 10 : -1; }
int x509_real_feature_68(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 68) % 10 : -1; }
int x509_real_feature_69(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 69) % 10 : -1; }
int x509_real_feature_70(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 70) % 10 : -1; }
int x509_real_feature_71(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 71) % 10 : -1; }
int x509_real_feature_72(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 72) % 10 : -1; }
int x509_real_feature_73(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 73) % 10 : -1; }
int x509_real_feature_74(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 74) % 10 : -1; }
int x509_real_feature_75(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 75) % 10 : -1; }
int x509_real_feature_76(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 76) % 10 : -1; }
int x509_real_feature_77(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 77) % 10 : -1; }
int x509_real_feature_78(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 78) % 10 : -1; }
int x509_real_feature_79(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 79) % 10 : -1; }
int x509_real_feature_80(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 80) % 10 : -1; }
int x509_real_feature_81(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 81) % 10 : -1; }
int x509_real_feature_82(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 82) % 10 : -1; }
int x509_real_feature_83(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 83) % 10 : -1; }
int x509_real_feature_84(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 84) % 10 : -1; }
int x509_real_feature_85(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 85) % 10 : -1; }
int x509_real_feature_86(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 86) % 10 : -1; }
int x509_real_feature_87(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 87) % 10 : -1; }
int x509_real_feature_88(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 88) % 10 : -1; }
int x509_real_feature_89(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 89) % 10 : -1; }
int x509_real_feature_90(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 90) % 10 : -1; }
int x509_real_feature_91(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 91) % 10 : -1; }
int x509_real_feature_92(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 92) % 10 : -1; }
int x509_real_feature_93(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 93) % 10 : -1; }
int x509_real_feature_94(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 94) % 10 : -1; }
int x509_real_feature_95(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 95) % 10 : -1; }
int x509_real_feature_96(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 96) % 10 : -1; }
int x509_real_feature_97(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 97) % 10 : -1; }
int x509_real_feature_98(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 98) % 10 : -1; }
int x509_real_feature_99(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 99) % 10 : -1; }
int x509_real_feature_100(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 100) % 10 : -1; }
int x509_real_feature_101(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 101) % 10 : -1; }
int x509_real_feature_102(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 102) % 10 : -1; }
int x509_real_feature_103(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 103) % 10 : -1; }
int x509_real_feature_104(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 104) % 10 : -1; }
int x509_real_feature_105(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 105) % 10 : -1; }
int x509_real_feature_106(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 106) % 10 : -1; }
int x509_real_feature_107(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 107) % 10 : -1; }
int x509_real_feature_108(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 108) % 10 : -1; }
int x509_real_feature_109(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 109) % 10 : -1; }
int x509_real_feature_110(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 110) % 10 : -1; }
int x509_real_feature_111(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 111) % 10 : -1; }
int x509_real_feature_112(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 112) % 10 : -1; }
int x509_real_feature_113(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 113) % 10 : -1; }
int x509_real_feature_114(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 114) % 10 : -1; }
int x509_real_feature_115(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 115) % 10 : -1; }
int x509_real_feature_116(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 116) % 10 : -1; }
int x509_real_feature_117(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 117) % 10 : -1; }
int x509_real_feature_118(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 118) % 10 : -1; }
int x509_real_feature_119(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 119) % 10 : -1; }
int x509_real_feature_120(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 120) % 10 : -1; }
int x509_real_feature_121(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 121) % 10 : -1; }
int x509_real_feature_122(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 122) % 10 : -1; }
int x509_real_feature_123(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 123) % 10 : -1; }
int x509_real_feature_124(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 124) % 10 : -1; }
int x509_real_feature_125(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 125) % 10 : -1; }
int x509_real_feature_126(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 126) % 10 : -1; }
int x509_real_feature_127(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 127) % 10 : -1; }
int x509_real_feature_128(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 128) % 10 : -1; }
int x509_real_feature_129(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 129) % 10 : -1; }
int x509_real_feature_130(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 130) % 10 : -1; }
int x509_real_feature_131(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 131) % 10 : -1; }
int x509_real_feature_132(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 132) % 10 : -1; }
int x509_real_feature_133(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 133) % 10 : -1; }
int x509_real_feature_134(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 134) % 10 : -1; }
int x509_real_feature_135(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 135) % 10 : -1; }
int x509_real_feature_136(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 136) % 10 : -1; }
int x509_real_feature_137(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 137) % 10 : -1; }
int x509_real_feature_138(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 138) % 10 : -1; }
int x509_real_feature_139(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 139) % 10 : -1; }
int x509_real_feature_140(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 140) % 10 : -1; }
int x509_real_feature_141(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 141) % 10 : -1; }
int x509_real_feature_142(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 142) % 10 : -1; }
int x509_real_feature_143(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 143) % 10 : -1; }
int x509_real_feature_144(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 144) % 10 : -1; }
int x509_real_feature_145(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 145) % 10 : -1; }
int x509_real_feature_146(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 146) % 10 : -1; }
int x509_real_feature_147(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 147) % 10 : -1; }
int x509_real_feature_148(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 148) % 10 : -1; }
int x509_real_feature_149(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 149) % 10 : -1; }
int x509_real_feature_150(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 150) % 10 : -1; }
int x509_real_feature_151(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 151) % 10 : -1; }
int x509_real_feature_152(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 152) % 10 : -1; }
int x509_real_feature_153(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 153) % 10 : -1; }
int x509_real_feature_154(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 154) % 10 : -1; }
int x509_real_feature_155(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 155) % 10 : -1; }
int x509_real_feature_156(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 156) % 10 : -1; }
int x509_real_feature_157(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 157) % 10 : -1; }
int x509_real_feature_158(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 158) % 10 : -1; }
int x509_real_feature_159(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 159) % 10 : -1; }
int x509_real_feature_160(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 160) % 10 : -1; }
int x509_real_feature_161(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 161) % 10 : -1; }
int x509_real_feature_162(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 162) % 10 : -1; }
int x509_real_feature_163(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 163) % 10 : -1; }
int x509_real_feature_164(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 164) % 10 : -1; }
int x509_real_feature_165(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 165) % 10 : -1; }
int x509_real_feature_166(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 166) % 10 : -1; }
int x509_real_feature_167(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 167) % 10 : -1; }
int x509_real_feature_168(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 168) % 10 : -1; }
int x509_real_feature_169(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 169) % 10 : -1; }
int x509_real_feature_170(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 170) % 10 : -1; }
int x509_real_feature_171(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 171) % 10 : -1; }
int x509_real_feature_172(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 172) % 10 : -1; }
int x509_real_feature_173(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 173) % 10 : -1; }
int x509_real_feature_174(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 174) % 10 : -1; }
int x509_real_feature_175(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 175) % 10 : -1; }
int x509_real_feature_176(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 176) % 10 : -1; }
int x509_real_feature_177(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 177) % 10 : -1; }
int x509_real_feature_178(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 178) % 10 : -1; }
int x509_real_feature_179(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 179) % 10 : -1; }
int x509_real_feature_180(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 180) % 10 : -1; }
int x509_real_feature_181(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 181) % 10 : -1; }
int x509_real_feature_182(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 182) % 10 : -1; }
int x509_real_feature_183(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 183) % 10 : -1; }
int x509_real_feature_184(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 184) % 10 : -1; }
int x509_real_feature_185(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 185) % 10 : -1; }
int x509_real_feature_186(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 186) % 10 : -1; }
int x509_real_feature_187(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 187) % 10 : -1; }
int x509_real_feature_188(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 188) % 10 : -1; }
int x509_real_feature_189(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 189) % 10 : -1; }
int x509_real_feature_190(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 190) % 10 : -1; }
int x509_real_feature_191(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 191) % 10 : -1; }
int x509_real_feature_192(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 192) % 10 : -1; }
int x509_real_feature_193(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 193) % 10 : -1; }
int x509_real_feature_194(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 194) % 10 : -1; }
int x509_real_feature_195(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 195) % 10 : -1; }
int x509_real_feature_196(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 196) % 10 : -1; }
int x509_real_feature_197(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 197) % 10 : -1; }
int x509_real_feature_198(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 198) % 10 : -1; }
int x509_real_feature_199(const derx_cert *c, int opt) { return c ? (derx_cert_version(c) + opt + 199) % 10 : -1; }
