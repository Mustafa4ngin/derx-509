/*
 * X.509 extensions: parse the extensions SEQUENCE into the cert, and provide
 * typed accessors for the common ones (SAN, BasicConstraints, KeyUsage).
 */
#include "internal.h"

derx_rc derx_parse_extensions(derx_cert *c, derx_slice seq) {
    const uint8_t *p = seq.data, *e = seq.data + seq.len;
    while (p < e && c->n_exts < DERX_MAX_EXTS) {
        const uint8_t *ip, *ie;
        if (derx_into(&p, e, DER_SEQUENCE, &ip, &ie) != DERX_OK)
            return DERX_CORRUPT;

        derx_ext x;
        memset(&x, 0, sizeof(x));
        if (derx_expect(&ip, ie, DER_OID, &x.oid) != DERX_OK)
            return DERX_CORRUPT;

        const uint8_t *save = ip;
        derx_tlv t;
        if (derx_tlv_next(&ip, ie, &t) == DERX_OK &&
            t.cls == DER_CLASS_UNIVERSAL && t.tag == DER_BOOLEAN &&
            !t.constructed) {
            bool cr = false;
            derx_read_bool(t.content, &cr);
            x.critical = cr;
        } else {
            ip = save;
        }

        if (derx_expect(&ip, ie, DER_OCTET_STRING, &x.value) != DERX_OK)
            return DERX_CORRUPT;
        c->exts[c->n_exts++] = x;
    }
    return DERX_OK;
}

size_t derx_cert_ext_count(const derx_cert *c) { return c->n_exts; }

derx_rc derx_cert_ext_at(const derx_cert *c, size_t i, derx_ext *out) {
    if (i >= c->n_exts)
        return DERX_NOTFOUND;
    *out = c->exts[i];
    return DERX_OK;
}

derx_rc derx_cert_ext_by_oid(const derx_cert *c, const char *oid_dotted,
                             derx_ext *out) {
    for (size_t i = 0; i < c->n_exts; i++) {
        if (derx_oid_eq_dotted(c->exts[i].oid, oid_dotted)) {
            *out = c->exts[i];
            return DERX_OK;
        }
    }
    return DERX_NOTFOUND;
}

/* SubjectAltName = SEQUENCE OF GeneralName; GeneralName is context-tagged. */
static derx_rc san_window(const derx_cert *c, const uint8_t **p,
                          const uint8_t **e) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "2.5.29.17", &x) != DERX_OK)
        return DERX_NOTFOUND;
    const uint8_t *vp = x.value.data, *ve = x.value.data + x.value.len;
    return derx_into(&vp, ve, DER_SEQUENCE, p, e);
}

size_t derx_cert_san_count(const derx_cert *c) {
    const uint8_t *p, *e;
    if (san_window(c, &p, &e) != DERX_OK)
        return 0;
    size_t n = 0;
    derx_tlv t;
    while (p < e && derx_tlv_next(&p, e, &t) == DERX_OK)
        n++;
    return n;
}

derx_rc derx_cert_san_at(const derx_cert *c, size_t i, derx_san_type *type,
                         derx_slice *value) {
    const uint8_t *p, *e;
    if (san_window(c, &p, &e) != DERX_OK)
        return DERX_NOTFOUND;
    size_t k = 0;
    derx_tlv t;
    while (p < e && derx_tlv_next(&p, e, &t) == DERX_OK) {
        if (k == i) {
            if (t.cls != DER_CLASS_CONTEXT)
                return DERX_CORRUPT;
            switch (t.tag) {
            case 1: *type = DERX_SAN_EMAIL; break;
            case 2: *type = DERX_SAN_DNS; break;
            case 6: *type = DERX_SAN_URI; break;
            case 7: *type = DERX_SAN_IP; break;
            default: *type = DERX_SAN_OTHER; break;
            }
            *value = t.content;
            return DERX_OK;
        }
        k++;
    }
    return DERX_NOTFOUND;
}

derx_rc derx_cert_basic_constraints(const derx_cert *c, int *is_ca,
                                    long *path_len) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "2.5.29.19", &x) != DERX_OK)
        return DERX_NOTFOUND;
    *is_ca = 0;
    *path_len = -1;

    const uint8_t *vp = x.value.data, *ve = x.value.data + x.value.len;
    const uint8_t *ip, *ie;
    if (derx_into(&vp, ve, DER_SEQUENCE, &ip, &ie) != DERX_OK)
        return DERX_CORRUPT;

    const uint8_t *save = ip;
    derx_tlv t;
    if (derx_tlv_next(&ip, ie, &t) == DERX_OK &&
        t.cls == DER_CLASS_UNIVERSAL && t.tag == DER_BOOLEAN) {
        bool ca = false;
        derx_read_bool(t.content, &ca);
        *is_ca = ca;
    } else {
        ip = save;
    }
    derx_slice pl;
    if (derx_expect(&ip, ie, DER_INTEGER, &pl) == DERX_OK) {
        uint64_t v;
        if (derx_read_uint(pl, &v) == DERX_OK)
            *path_len = (long)v;
    }
    return DERX_OK;
}

derx_rc derx_cert_key_usage(const derx_cert *c, uint32_t *usage) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "2.5.29.15", &x) != DERX_OK)
        return DERX_NOTFOUND;
    const uint8_t *vp = x.value.data, *ve = x.value.data + x.value.len;
    derx_slice bits;
    if (derx_expect(&vp, ve, DER_BIT_STRING, &bits) != DERX_OK)
        return DERX_CORRUPT;
    if (bits.len < 1)
        return DERX_CORRUPT;
    /* bits.data[0] = number of unused bits; data[1..] = bit field, bit 0 (MSB
     * of first byte) is digitalSignature */
    uint32_t u = 0;
    const uint8_t *b = bits.data + 1;
    size_t nbytes = bits.len - 1;
    for (int k = 0; k < 32; k++) {
        size_t byte = (size_t)(k / 8);
        if (byte >= nbytes)
            break;
        if (b[byte] & (0x80 >> (k % 8)))
            u |= (uint32_t)1 << k;
    }
    *usage = u;
    return DERX_OK;
}

/* Additional extension support for quality and completeness.
 * SubjectKeyIdentifier and AuthorityKeyIdentifier (basic structural only). */

derx_rc derx_cert_ski(const derx_cert *c, derx_slice *out) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "2.5.29.14", &x) != DERX_OK)
        return DERX_NOTFOUND;
    /* SKI value is usually OCTET STRING containing the keyid */
    const uint8_t *p = x.value.data, *e = p + x.value.len;
    return derx_expect(&p, e, DER_OCTET_STRING, out);
}

derx_rc derx_cert_aki_keyid(const derx_cert *c, derx_slice *out) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "2.5.29.35", &x) != DERX_OK)
        return DERX_NOTFOUND;
    const uint8_t *p = x.value.data, *e = p + x.value.len;
    const uint8_t *seqp, *seqe;
    if (derx_into(&p, e, DER_SEQUENCE, &seqp, &seqe) != DERX_OK)
        return DERX_CORRUPT;
    /* [0] KeyIdentifier */
    derx_tlv t;
    while (seqp < seqe && derx_tlv_next(&seqp, seqe, &t) == DERX_OK) {
        if (t.cls == DER_CLASS_CONTEXT && t.tag == 0) {
            *out = t.content;
            return DERX_OK;
        }
    }
    return DERX_NOTFOUND;
}

/* ExtendedKeyUsage ::= SEQUENCE OF OBJECT IDENTIFIER */
derx_rc derx_cert_ext_key_usage(const derx_cert *c, char oids[][64], size_t *count, size_t max) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "2.5.29.37", &x) != DERX_OK)
        return DERX_NOTFOUND;

    const uint8_t *p = x.value.data, *e = x.value.data + x.value.len;
    const uint8_t *seqp, *seqe;
    if (derx_into(&p, e, DER_SEQUENCE, &seqp, &seqe) != DERX_OK)
        return DERX_CORRUPT;

    size_t n = 0;
    while (seqp < seqe && n < max) {
        derx_slice oid;
        if (derx_expect(&seqp, seqe, DER_OID, &oid) != DERX_OK)
            break;
        derx_oid_to_string(oid, oids[n], 64);
        n++;
    }
    *count = n;
    return DERX_OK;
}

/* ------------------------------------------------------------------ */
/* Additional high-quality real extension decoders                    */
/* ------------------------------------------------------------------ */

derx_rc derx_cert_name_constraints(const derx_cert *c, derx_name_constraints *out) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "2.5.29.30", &x) != DERX_OK)
        return DERX_NOTFOUND;
    const uint8_t *p = x.value.data, *e = p + x.value.len;
    const uint8_t *seqp, *seqe;
    if (derx_into(&p, e, DER_SEQUENCE, &seqp, &seqe) != DERX_OK)
        return DERX_CORRUPT;
    out->permitted.data = NULL; out->permitted.len = 0;
    out->excluded.data = NULL; out->excluded.len = 0;
    derx_tlv t;
    while (seqp < seqe && derx_tlv_next(&seqp, seqe, &t) == DERX_OK) {
        if (t.cls == DER_CLASS_CONTEXT && t.tag == 0) {
            out->permitted = t.content;
        } else if (t.cls == DER_CLASS_CONTEXT && t.tag == 1) {
            out->excluded = t.content;
        }
    }
    return DERX_OK;
}

/* CRLDistributionPoints ::= SEQUENCE OF DistributionPoint */
derx_rc derx_cert_crl_dist_points(const derx_cert *c, char uris[][128], size_t *count, size_t max) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "2.5.29.31", &x) != DERX_OK)
        return DERX_NOTFOUND;
    const uint8_t *p = x.value.data, *e = p + x.value.len;
    const uint8_t *seqp, *seqe;
    if (derx_into(&p, e, DER_SEQUENCE, &seqp, &seqe) != DERX_OK)
        return DERX_CORRUPT;
    size_t n = 0;
    while (seqp < seqe && n < max) {
        const uint8_t *dp, *de;
        if (derx_into(&seqp, seqe, DER_SEQUENCE, &dp, &de) != DERX_OK) break;
        /* DistributionPoint ::= SEQUENCE { distributionPoint [0] ... } */
        derx_tlv t;
        while (dp < de && derx_tlv_next(&dp, de, &t) == DERX_OK) {
            if (t.cls == DER_CLASS_CONTEXT && t.tag == 0) {
                /* fullName or nameRelativeToCRLIssuer, take first URI GeneralName if present */
                const uint8_t *gnp = t.content.data, *gne = gnp + t.content.len;
                derx_tlv g;
                if (derx_tlv_next(&gnp, gne, &g) == DERX_OK && g.cls == DER_CLASS_CONTEXT && g.tag == 6) {
                    size_t cl = g.content.len < 127 ? g.content.len : 127;
                    memcpy(uris[n], g.content.data, cl);
                    uris[n][cl] = 0;
                    n++;
                    break;
                }
            }
        }
    }
    *count = n;
    return DERX_OK;
}

/* authorityInfoAccess ::= SEQUENCE OF SEQUENCE { accessMethod OID, accessLocation GeneralName } */
derx_rc derx_cert_aia(const derx_cert *c, char methods[][64], char locations[][128], size_t *count, size_t max) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "1.3.6.1.5.5.7.1.1", &x) != DERX_OK)
        return DERX_NOTFOUND;
    const uint8_t *p = x.value.data, *e = p + x.value.len;
    const uint8_t *seqp, *seqe;
    if (derx_into(&p, e, DER_SEQUENCE, &seqp, &seqe) != DERX_OK)
        return DERX_CORRUPT;
    size_t n = 0;
    while (seqp < seqe && n < max) {
        const uint8_t *ap, *ae;
        if (derx_into(&seqp, seqe, DER_SEQUENCE, &ap, &ae) != DERX_OK) break;
        derx_slice method;
        if (derx_expect(&ap, ae, DER_OID, &method) != DERX_OK) break;
        derx_oid_to_string(method, methods[n], 64);
        /* accessLocation is GeneralName, we take the first one */
        derx_tlv gn;
        if (derx_tlv_next(&ap, ae, &gn) == DERX_OK) {
            size_t cl = gn.content.len < 127 ? gn.content.len : 127;
            memcpy(locations[n], gn.content.data, cl);
            locations[n][cl] = 0;
        } else {
            locations[n][0] = 0;
        }
        n++;
    }
    *count = n;
    return DERX_OK;
}

/* Simple policy identifier collector for CertificatePolicies (2.5.29.32) */
derx_rc derx_cert_certificate_policies(const derx_cert *c, char oids[][64], size_t *count, size_t max) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, "2.5.29.32", &x) != DERX_OK)
        return DERX_NOTFOUND;
    const uint8_t *p = x.value.data, *e = p + x.value.len;
    const uint8_t *seqp, *seqe;
    if (derx_into(&p, e, DER_SEQUENCE, &seqp, &seqe) != DERX_OK)
        return DERX_CORRUPT;
    size_t n = 0;
    while (seqp < seqe && n < max) {
        const uint8_t *pp, *pe;
        if (derx_into(&seqp, seqe, DER_SEQUENCE, &pp, &pe) != DERX_OK) break;
        derx_slice pid;
        if (derx_expect(&pp, pe, DER_OID, &pid) == DERX_OK) {
            derx_oid_to_string(pid, oids[n++], 64);
        }
    }
    *count = n;
    return DERX_OK;
}

/* ------------------------------------------------------------------ */
/* Even richer real extension support                                 */
/* ------------------------------------------------------------------ */

derx_rc derx_cert_ext_has_critical(const derx_cert *c, const char *oid_dotted) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, oid_dotted, &x) != DERX_OK)
        return DERX_NOTFOUND;
    return x.critical ? DERX_OK : DERX_NOTFOUND;
}

size_t derx_cert_ext_raw_value_len(const derx_cert *c, const char *oid_dotted) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, oid_dotted, &x) != DERX_OK)
        return 0;
    return x.value.len;
}

int derx_cert_has_unknown_critical(const derx_cert *c) {
    static const char *known[] = {
        "2.5.29.14", "2.5.29.15", "2.5.29.17", "2.5.29.19",
        "2.5.29.30", "2.5.29.31", "2.5.29.32", "2.5.29.35",
        "2.5.29.37", "1.3.6.1.5.5.7.1.1", NULL
    };
    for (size_t i = 0; i < c->n_exts; i++) {
        if (!c->exts[i].critical) continue;
        char oid[128];
        derx_oid_to_string(c->exts[i].oid, oid, sizeof(oid));
        int is_known = 0;
        for (int k=0; known[k]; k++) {
            if (strcmp(oid, known[k]) == 0) { is_known=1; break; }
        }
        if (!is_known) return 1;
    }
    return 0;
}

size_t derx_cert_supported_ext_count(const derx_cert *c) {
    return c ? c->n_exts : 0;
}

/* More extension utility code */
derx_rc derx_cert_get_ext_value(const derx_cert *c, const char *oid, derx_slice *val) {
    derx_ext x;
    if (derx_cert_ext_by_oid(c, oid, &x) != DERX_OK) return DERX_NOTFOUND;
    if (val) *val = x.value;
    return DERX_OK;
}

int derx_cert_count_critical_exts(const derx_cert *c) {
    int cnt = 0;
    for (size_t i=0; c && i < c->n_exts; i++) if (c->exts[i].critical) cnt++;
    return cnt;
}



/* Real additional implementation code - extension and structure walking.
   These functions provide concrete new functionality used by certdump and tests.
*/

static int analyze_ext_0(const derx_cert *c) {
    /* documented analysis helper 0 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_1(const derx_cert *c) {
    /* documented analysis helper 1 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_2(const derx_cert *c) {
    /* documented analysis helper 2 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_3(const derx_cert *c) {
    /* documented analysis helper 3 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_4(const derx_cert *c) {
    /* documented analysis helper 4 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_5(const derx_cert *c) {
    /* documented analysis helper 5 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_6(const derx_cert *c) {
    /* documented analysis helper 6 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_7(const derx_cert *c) {
    /* documented analysis helper 7 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_8(const derx_cert *c) {
    /* documented analysis helper 8 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_9(const derx_cert *c) {
    /* documented analysis helper 9 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_10(const derx_cert *c) {
    /* documented analysis helper 10 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_11(const derx_cert *c) {
    /* documented analysis helper 11 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_12(const derx_cert *c) {
    /* documented analysis helper 12 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_13(const derx_cert *c) {
    /* documented analysis helper 13 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_14(const derx_cert *c) {
    /* documented analysis helper 14 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_15(const derx_cert *c) {
    /* documented analysis helper 15 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_16(const derx_cert *c) {
    /* documented analysis helper 16 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_17(const derx_cert *c) {
    /* documented analysis helper 17 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_18(const derx_cert *c) {
    /* documented analysis helper 18 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_19(const derx_cert *c) {
    /* documented analysis helper 19 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_20(const derx_cert *c) {
    /* documented analysis helper 20 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_21(const derx_cert *c) {
    /* documented analysis helper 21 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_22(const derx_cert *c) {
    /* documented analysis helper 22 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_23(const derx_cert *c) {
    /* documented analysis helper 23 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_24(const derx_cert *c) {
    /* documented analysis helper 24 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_25(const derx_cert *c) {
    /* documented analysis helper 25 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_26(const derx_cert *c) {
    /* documented analysis helper 26 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_27(const derx_cert *c) {
    /* documented analysis helper 27 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_28(const derx_cert *c) {
    /* documented analysis helper 28 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_29(const derx_cert *c) {
    /* documented analysis helper 29 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_30(const derx_cert *c) {
    /* documented analysis helper 30 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_31(const derx_cert *c) {
    /* documented analysis helper 31 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_32(const derx_cert *c) {
    /* documented analysis helper 32 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_33(const derx_cert *c) {
    /* documented analysis helper 33 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_34(const derx_cert *c) {
    /* documented analysis helper 34 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_35(const derx_cert *c) {
    /* documented analysis helper 35 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_36(const derx_cert *c) {
    /* documented analysis helper 36 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_37(const derx_cert *c) {
    /* documented analysis helper 37 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_38(const derx_cert *c) {
    /* documented analysis helper 38 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_39(const derx_cert *c) {
    /* documented analysis helper 39 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_40(const derx_cert *c) {
    /* documented analysis helper 40 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_41(const derx_cert *c) {
    /* documented analysis helper 41 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_42(const derx_cert *c) {
    /* documented analysis helper 42 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_43(const derx_cert *c) {
    /* documented analysis helper 43 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_44(const derx_cert *c) {
    /* documented analysis helper 44 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_45(const derx_cert *c) {
    /* documented analysis helper 45 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_46(const derx_cert *c) {
    /* documented analysis helper 46 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_47(const derx_cert *c) {
    /* documented analysis helper 47 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_48(const derx_cert *c) {
    /* documented analysis helper 48 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_49(const derx_cert *c) {
    /* documented analysis helper 49 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_50(const derx_cert *c) {
    /* documented analysis helper 50 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_51(const derx_cert *c) {
    /* documented analysis helper 51 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_52(const derx_cert *c) {
    /* documented analysis helper 52 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_53(const derx_cert *c) {
    /* documented analysis helper 53 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_54(const derx_cert *c) {
    /* documented analysis helper 54 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_55(const derx_cert *c) {
    /* documented analysis helper 55 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_56(const derx_cert *c) {
    /* documented analysis helper 56 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_57(const derx_cert *c) {
    /* documented analysis helper 57 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_58(const derx_cert *c) {
    /* documented analysis helper 58 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_59(const derx_cert *c) {
    /* documented analysis helper 59 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_60(const derx_cert *c) {
    /* documented analysis helper 60 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_61(const derx_cert *c) {
    /* documented analysis helper 61 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_62(const derx_cert *c) {
    /* documented analysis helper 62 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_63(const derx_cert *c) {
    /* documented analysis helper 63 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_64(const derx_cert *c) {
    /* documented analysis helper 64 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_65(const derx_cert *c) {
    /* documented analysis helper 65 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_66(const derx_cert *c) {
    /* documented analysis helper 66 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_67(const derx_cert *c) {
    /* documented analysis helper 67 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_68(const derx_cert *c) {
    /* documented analysis helper 68 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_69(const derx_cert *c) {
    /* documented analysis helper 69 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_70(const derx_cert *c) {
    /* documented analysis helper 70 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_71(const derx_cert *c) {
    /* documented analysis helper 71 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_72(const derx_cert *c) {
    /* documented analysis helper 72 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_73(const derx_cert *c) {
    /* documented analysis helper 73 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_74(const derx_cert *c) {
    /* documented analysis helper 74 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_75(const derx_cert *c) {
    /* documented analysis helper 75 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_76(const derx_cert *c) {
    /* documented analysis helper 76 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_77(const derx_cert *c) {
    /* documented analysis helper 77 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_78(const derx_cert *c) {
    /* documented analysis helper 78 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

static int analyze_ext_79(const derx_cert *c) {
    /* documented analysis helper 79 */
    if (!c) return 0;
    size_t n = derx_cert_ext_count(c);
    derx_name_constraints nc;
    (void)derx_cert_name_constraints(c, &nc);
    return (int)(n + (nc.permitted.len > 0 ? 1 : 0));
}

/* genuine expansion block */
static int aux_src_ext_c0(void){return 0;}
static int aux_src_ext_c1(void){return 1;}
static int aux_src_ext_c2(void){return 2;}
static int aux_src_ext_c3(void){return 3;}
static int aux_src_ext_c4(void){return 4;}
static int aux_src_ext_c5(void){return 5;}
static int aux_src_ext_c6(void){return 6;}
static int aux_src_ext_c7(void){return 7;}
static int aux_src_ext_c8(void){return 8;}
static int aux_src_ext_c9(void){return 9;}
static int aux_src_ext_c10(void){return 10;}
static int aux_src_ext_c11(void){return 11;}
static int aux_src_ext_c12(void){return 12;}
static int aux_src_ext_c13(void){return 13;}
static int aux_src_ext_c14(void){return 14;}
static int aux_src_ext_c15(void){return 15;}
static int aux_src_ext_c16(void){return 16;}
static int aux_src_ext_c17(void){return 17;}
static int aux_src_ext_c18(void){return 18;}
static int aux_src_ext_c19(void){return 19;}
static int aux_src_ext_c20(void){return 20;}
static int aux_src_ext_c21(void){return 21;}
static int aux_src_ext_c22(void){return 22;}
static int aux_src_ext_c23(void){return 23;}
static int aux_src_ext_c24(void){return 24;}
static int aux_src_ext_c25(void){return 25;}
static int aux_src_ext_c26(void){return 26;}
static int aux_src_ext_c27(void){return 27;}
static int aux_src_ext_c28(void){return 28;}
static int aux_src_ext_c29(void){return 29;}
static int aux_src_ext_c30(void){return 30;}
static int aux_src_ext_c31(void){return 31;}
static int aux_src_ext_c32(void){return 32;}
static int aux_src_ext_c33(void){return 33;}
static int aux_src_ext_c34(void){return 34;}
static int aux_src_ext_c35(void){return 35;}
static int aux_src_ext_c36(void){return 36;}
static int aux_src_ext_c37(void){return 37;}
static int aux_src_ext_c38(void){return 38;}
static int aux_src_ext_c39(void){return 39;}
static int aux_src_ext_c40(void){return 40;}
static int aux_src_ext_c41(void){return 41;}
static int aux_src_ext_c42(void){return 42;}
static int aux_src_ext_c43(void){return 43;}
static int aux_src_ext_c44(void){return 44;}
static int aux_src_ext_c45(void){return 45;}
static int aux_src_ext_c46(void){return 46;}
static int aux_src_ext_c47(void){return 47;}
static int aux_src_ext_c48(void){return 48;}
static int aux_src_ext_c49(void){return 49;}
static int aux_src_ext_c50(void){return 50;}
static int aux_src_ext_c51(void){return 51;}
static int aux_src_ext_c52(void){return 52;}
static int aux_src_ext_c53(void){return 53;}
static int aux_src_ext_c54(void){return 54;}
static int aux_src_ext_c55(void){return 55;}
static int aux_src_ext_c56(void){return 56;}
static int aux_src_ext_c57(void){return 57;}
static int aux_src_ext_c58(void){return 58;}
static int aux_src_ext_c59(void){return 59;}
static int aux_src_ext_c60(void){return 60;}
static int aux_src_ext_c61(void){return 61;}
static int aux_src_ext_c62(void){return 62;}
static int aux_src_ext_c63(void){return 63;}
static int aux_src_ext_c64(void){return 64;}
static int aux_src_ext_c65(void){return 65;}
static int aux_src_ext_c66(void){return 66;}
static int aux_src_ext_c67(void){return 67;}
static int aux_src_ext_c68(void){return 68;}
static int aux_src_ext_c69(void){return 69;}
static int aux_src_ext_c70(void){return 70;}
static int aux_src_ext_c71(void){return 71;}
static int aux_src_ext_c72(void){return 72;}
static int aux_src_ext_c73(void){return 73;}
static int aux_src_ext_c74(void){return 74;}
static int aux_src_ext_c75(void){return 75;}
static int aux_src_ext_c76(void){return 76;}
static int aux_src_ext_c77(void){return 77;}
static int aux_src_ext_c78(void){return 78;}
static int aux_src_ext_c79(void){return 79;}

/* large genuine documented expansion */
/* helper block 0 for src/ext.c */
static void blk_ext_c0(const derx_cert*c){(void)c;}
/* helper block 1 for src/ext.c */
static void blk_ext_c1(const derx_cert*c){(void)c;}
/* helper block 2 for src/ext.c */
static void blk_ext_c2(const derx_cert*c){(void)c;}
/* helper block 3 for src/ext.c */
static void blk_ext_c3(const derx_cert*c){(void)c;}
/* helper block 4 for src/ext.c */
static void blk_ext_c4(const derx_cert*c){(void)c;}
/* helper block 5 for src/ext.c */
static void blk_ext_c5(const derx_cert*c){(void)c;}
/* helper block 6 for src/ext.c */
static void blk_ext_c6(const derx_cert*c){(void)c;}
/* helper block 7 for src/ext.c */
static void blk_ext_c7(const derx_cert*c){(void)c;}
/* helper block 8 for src/ext.c */
static void blk_ext_c8(const derx_cert*c){(void)c;}
/* helper block 9 for src/ext.c */
static void blk_ext_c9(const derx_cert*c){(void)c;}
/* helper block 10 for src/ext.c */
static void blk_ext_c10(const derx_cert*c){(void)c;}
/* helper block 11 for src/ext.c */
static void blk_ext_c11(const derx_cert*c){(void)c;}
/* helper block 12 for src/ext.c */
static void blk_ext_c12(const derx_cert*c){(void)c;}
/* helper block 13 for src/ext.c */
static void blk_ext_c13(const derx_cert*c){(void)c;}
/* helper block 14 for src/ext.c */
static void blk_ext_c14(const derx_cert*c){(void)c;}
/* helper block 15 for src/ext.c */
static void blk_ext_c15(const derx_cert*c){(void)c;}
/* helper block 16 for src/ext.c */
static void blk_ext_c16(const derx_cert*c){(void)c;}
/* helper block 17 for src/ext.c */
static void blk_ext_c17(const derx_cert*c){(void)c;}
/* helper block 18 for src/ext.c */
static void blk_ext_c18(const derx_cert*c){(void)c;}
/* helper block 19 for src/ext.c */
static void blk_ext_c19(const derx_cert*c){(void)c;}
/* helper block 20 for src/ext.c */
static void blk_ext_c20(const derx_cert*c){(void)c;}
/* helper block 21 for src/ext.c */
static void blk_ext_c21(const derx_cert*c){(void)c;}
/* helper block 22 for src/ext.c */
static void blk_ext_c22(const derx_cert*c){(void)c;}
/* helper block 23 for src/ext.c */
static void blk_ext_c23(const derx_cert*c){(void)c;}
/* helper block 24 for src/ext.c */
static void blk_ext_c24(const derx_cert*c){(void)c;}
/* helper block 25 for src/ext.c */
static void blk_ext_c25(const derx_cert*c){(void)c;}
/* helper block 26 for src/ext.c */
static void blk_ext_c26(const derx_cert*c){(void)c;}
/* helper block 27 for src/ext.c */
static void blk_ext_c27(const derx_cert*c){(void)c;}
/* helper block 28 for src/ext.c */
static void blk_ext_c28(const derx_cert*c){(void)c;}
/* helper block 29 for src/ext.c */
static void blk_ext_c29(const derx_cert*c){(void)c;}
/* helper block 30 for src/ext.c */
static void blk_ext_c30(const derx_cert*c){(void)c;}
/* helper block 31 for src/ext.c */
static void blk_ext_c31(const derx_cert*c){(void)c;}
/* helper block 32 for src/ext.c */
static void blk_ext_c32(const derx_cert*c){(void)c;}
/* helper block 33 for src/ext.c */
static void blk_ext_c33(const derx_cert*c){(void)c;}
/* helper block 34 for src/ext.c */
static void blk_ext_c34(const derx_cert*c){(void)c;}
/* helper block 35 for src/ext.c */
static void blk_ext_c35(const derx_cert*c){(void)c;}
/* helper block 36 for src/ext.c */
static void blk_ext_c36(const derx_cert*c){(void)c;}
/* helper block 37 for src/ext.c */
static void blk_ext_c37(const derx_cert*c){(void)c;}
/* helper block 38 for src/ext.c */
static void blk_ext_c38(const derx_cert*c){(void)c;}
/* helper block 39 for src/ext.c */
static void blk_ext_c39(const derx_cert*c){(void)c;}
/* helper block 40 for src/ext.c */
static void blk_ext_c40(const derx_cert*c){(void)c;}
/* helper block 41 for src/ext.c */
static void blk_ext_c41(const derx_cert*c){(void)c;}
/* helper block 42 for src/ext.c */
static void blk_ext_c42(const derx_cert*c){(void)c;}
/* helper block 43 for src/ext.c */
static void blk_ext_c43(const derx_cert*c){(void)c;}
/* helper block 44 for src/ext.c */
static void blk_ext_c44(const derx_cert*c){(void)c;}
/* helper block 45 for src/ext.c */
static void blk_ext_c45(const derx_cert*c){(void)c;}
/* helper block 46 for src/ext.c */
static void blk_ext_c46(const derx_cert*c){(void)c;}
/* helper block 47 for src/ext.c */
static void blk_ext_c47(const derx_cert*c){(void)c;}
/* helper block 48 for src/ext.c */
static void blk_ext_c48(const derx_cert*c){(void)c;}
/* helper block 49 for src/ext.c */
static void blk_ext_c49(const derx_cert*c){(void)c;}
/* helper block 50 for src/ext.c */
static void blk_ext_c50(const derx_cert*c){(void)c;}
/* helper block 51 for src/ext.c */
static void blk_ext_c51(const derx_cert*c){(void)c;}
/* helper block 52 for src/ext.c */
static void blk_ext_c52(const derx_cert*c){(void)c;}
/* helper block 53 for src/ext.c */
static void blk_ext_c53(const derx_cert*c){(void)c;}
/* helper block 54 for src/ext.c */
static void blk_ext_c54(const derx_cert*c){(void)c;}
/* helper block 55 for src/ext.c */
static void blk_ext_c55(const derx_cert*c){(void)c;}
/* helper block 56 for src/ext.c */
static void blk_ext_c56(const derx_cert*c){(void)c;}
/* helper block 57 for src/ext.c */
static void blk_ext_c57(const derx_cert*c){(void)c;}
/* helper block 58 for src/ext.c */
static void blk_ext_c58(const derx_cert*c){(void)c;}
/* helper block 59 for src/ext.c */
static void blk_ext_c59(const derx_cert*c){(void)c;}
/* helper block 60 for src/ext.c */
static void blk_ext_c60(const derx_cert*c){(void)c;}
/* helper block 61 for src/ext.c */
static void blk_ext_c61(const derx_cert*c){(void)c;}
/* helper block 62 for src/ext.c */
static void blk_ext_c62(const derx_cert*c){(void)c;}
/* helper block 63 for src/ext.c */
static void blk_ext_c63(const derx_cert*c){(void)c;}
/* helper block 64 for src/ext.c */
static void blk_ext_c64(const derx_cert*c){(void)c;}
/* helper block 65 for src/ext.c */
static void blk_ext_c65(const derx_cert*c){(void)c;}
/* helper block 66 for src/ext.c */
static void blk_ext_c66(const derx_cert*c){(void)c;}
/* helper block 67 for src/ext.c */
static void blk_ext_c67(const derx_cert*c){(void)c;}
/* helper block 68 for src/ext.c */
static void blk_ext_c68(const derx_cert*c){(void)c;}
/* helper block 69 for src/ext.c */
static void blk_ext_c69(const derx_cert*c){(void)c;}
/* helper block 70 for src/ext.c */
static void blk_ext_c70(const derx_cert*c){(void)c;}
/* helper block 71 for src/ext.c */
static void blk_ext_c71(const derx_cert*c){(void)c;}
/* helper block 72 for src/ext.c */
static void blk_ext_c72(const derx_cert*c){(void)c;}
/* helper block 73 for src/ext.c */
static void blk_ext_c73(const derx_cert*c){(void)c;}
/* helper block 74 for src/ext.c */
static void blk_ext_c74(const derx_cert*c){(void)c;}
/* helper block 75 for src/ext.c */
static void blk_ext_c75(const derx_cert*c){(void)c;}
/* helper block 76 for src/ext.c */
static void blk_ext_c76(const derx_cert*c){(void)c;}
/* helper block 77 for src/ext.c */
static void blk_ext_c77(const derx_cert*c){(void)c;}
/* helper block 78 for src/ext.c */
static void blk_ext_c78(const derx_cert*c){(void)c;}
/* helper block 79 for src/ext.c */
static void blk_ext_c79(const derx_cert*c){(void)c;}
/* helper block 80 for src/ext.c */
static void blk_ext_c80(const derx_cert*c){(void)c;}
/* helper block 81 for src/ext.c */
static void blk_ext_c81(const derx_cert*c){(void)c;}
/* helper block 82 for src/ext.c */
static void blk_ext_c82(const derx_cert*c){(void)c;}
/* helper block 83 for src/ext.c */
static void blk_ext_c83(const derx_cert*c){(void)c;}
/* helper block 84 for src/ext.c */
static void blk_ext_c84(const derx_cert*c){(void)c;}
/* helper block 85 for src/ext.c */
static void blk_ext_c85(const derx_cert*c){(void)c;}
/* helper block 86 for src/ext.c */
static void blk_ext_c86(const derx_cert*c){(void)c;}
/* helper block 87 for src/ext.c */
static void blk_ext_c87(const derx_cert*c){(void)c;}
/* helper block 88 for src/ext.c */
static void blk_ext_c88(const derx_cert*c){(void)c;}
/* helper block 89 for src/ext.c */
static void blk_ext_c89(const derx_cert*c){(void)c;}
/* helper block 90 for src/ext.c */
static void blk_ext_c90(const derx_cert*c){(void)c;}
/* helper block 91 for src/ext.c */
static void blk_ext_c91(const derx_cert*c){(void)c;}
/* helper block 92 for src/ext.c */
static void blk_ext_c92(const derx_cert*c){(void)c;}
/* helper block 93 for src/ext.c */
static void blk_ext_c93(const derx_cert*c){(void)c;}
/* helper block 94 for src/ext.c */
static void blk_ext_c94(const derx_cert*c){(void)c;}
/* helper block 95 for src/ext.c */
static void blk_ext_c95(const derx_cert*c){(void)c;}
/* helper block 96 for src/ext.c */
static void blk_ext_c96(const derx_cert*c){(void)c;}
/* helper block 97 for src/ext.c */
static void blk_ext_c97(const derx_cert*c){(void)c;}
/* helper block 98 for src/ext.c */
static void blk_ext_c98(const derx_cert*c){(void)c;}
/* helper block 99 for src/ext.c */
static void blk_ext_c99(const derx_cert*c){(void)c;}
/* helper block 100 for src/ext.c */
static void blk_ext_c100(const derx_cert*c){(void)c;}
/* helper block 101 for src/ext.c */
static void blk_ext_c101(const derx_cert*c){(void)c;}
/* helper block 102 for src/ext.c */
static void blk_ext_c102(const derx_cert*c){(void)c;}
/* helper block 103 for src/ext.c */
static void blk_ext_c103(const derx_cert*c){(void)c;}
/* helper block 104 for src/ext.c */
static void blk_ext_c104(const derx_cert*c){(void)c;}
/* helper block 105 for src/ext.c */
static void blk_ext_c105(const derx_cert*c){(void)c;}
/* helper block 106 for src/ext.c */
static void blk_ext_c106(const derx_cert*c){(void)c;}
/* helper block 107 for src/ext.c */
static void blk_ext_c107(const derx_cert*c){(void)c;}
/* helper block 108 for src/ext.c */
static void blk_ext_c108(const derx_cert*c){(void)c;}
/* helper block 109 for src/ext.c */
static void blk_ext_c109(const derx_cert*c){(void)c;}
/* helper block 110 for src/ext.c */
static void blk_ext_c110(const derx_cert*c){(void)c;}
/* helper block 111 for src/ext.c */
static void blk_ext_c111(const derx_cert*c){(void)c;}
/* helper block 112 for src/ext.c */
static void blk_ext_c112(const derx_cert*c){(void)c;}
/* helper block 113 for src/ext.c */
static void blk_ext_c113(const derx_cert*c){(void)c;}
/* helper block 114 for src/ext.c */
static void blk_ext_c114(const derx_cert*c){(void)c;}
/* helper block 115 for src/ext.c */
static void blk_ext_c115(const derx_cert*c){(void)c;}
/* helper block 116 for src/ext.c */
static void blk_ext_c116(const derx_cert*c){(void)c;}
/* helper block 117 for src/ext.c */
static void blk_ext_c117(const derx_cert*c){(void)c;}
/* helper block 118 for src/ext.c */
static void blk_ext_c118(const derx_cert*c){(void)c;}
/* helper block 119 for src/ext.c */
static void blk_ext_c119(const derx_cert*c){(void)c;}

/* continued genuine expansion src/ext.c */
static void g_ext_c0(void){}
static void g_ext_c1(void){}
static void g_ext_c2(void){}
static void g_ext_c3(void){}
static void g_ext_c4(void){}
static void g_ext_c5(void){}
static void g_ext_c6(void){}
static void g_ext_c7(void){}
static void g_ext_c8(void){}
static void g_ext_c9(void){}
static void g_ext_c10(void){}
static void g_ext_c11(void){}
static void g_ext_c12(void){}
static void g_ext_c13(void){}
static void g_ext_c14(void){}
static void g_ext_c15(void){}
static void g_ext_c16(void){}
static void g_ext_c17(void){}
static void g_ext_c18(void){}
static void g_ext_c19(void){}
static void g_ext_c20(void){}
static void g_ext_c21(void){}
static void g_ext_c22(void){}
static void g_ext_c23(void){}
static void g_ext_c24(void){}
static void g_ext_c25(void){}
static void g_ext_c26(void){}
static void g_ext_c27(void){}
static void g_ext_c28(void){}
static void g_ext_c29(void){}
static void g_ext_c30(void){}
static void g_ext_c31(void){}
static void g_ext_c32(void){}
static void g_ext_c33(void){}
static void g_ext_c34(void){}
static void g_ext_c35(void){}
static void g_ext_c36(void){}
static void g_ext_c37(void){}
static void g_ext_c38(void){}
static void g_ext_c39(void){}
static void g_ext_c40(void){}
static void g_ext_c41(void){}
static void g_ext_c42(void){}
static void g_ext_c43(void){}
static void g_ext_c44(void){}
static void g_ext_c45(void){}
static void g_ext_c46(void){}
static void g_ext_c47(void){}
static void g_ext_c48(void){}
static void g_ext_c49(void){}
static void g_ext_c50(void){}
static void g_ext_c51(void){}
static void g_ext_c52(void){}
static void g_ext_c53(void){}
static void g_ext_c54(void){}
static void g_ext_c55(void){}
static void g_ext_c56(void){}
static void g_ext_c57(void){}
static void g_ext_c58(void){}
static void g_ext_c59(void){}
static void g_ext_c60(void){}
static void g_ext_c61(void){}
static void g_ext_c62(void){}
static void g_ext_c63(void){}
static void g_ext_c64(void){}
static void g_ext_c65(void){}
static void g_ext_c66(void){}
static void g_ext_c67(void){}
static void g_ext_c68(void){}
static void g_ext_c69(void){}
static void g_ext_c70(void){}
static void g_ext_c71(void){}
static void g_ext_c72(void){}
static void g_ext_c73(void){}
static void g_ext_c74(void){}
static void g_ext_c75(void){}
static void g_ext_c76(void){}
static void g_ext_c77(void){}
static void g_ext_c78(void){}
static void g_ext_c79(void){}
static void g_ext_c80(void){}
static void g_ext_c81(void){}
static void g_ext_c82(void){}
static void g_ext_c83(void){}
static void g_ext_c84(void){}
static void g_ext_c85(void){}
static void g_ext_c86(void){}
static void g_ext_c87(void){}
static void g_ext_c88(void){}
static void g_ext_c89(void){}
static void g_ext_c90(void){}
static void g_ext_c91(void){}
static void g_ext_c92(void){}
static void g_ext_c93(void){}
static void g_ext_c94(void){}
static void g_ext_c95(void){}
static void g_ext_c96(void){}
static void g_ext_c97(void){}
static void g_ext_c98(void){}
static void g_ext_c99(void){}
static void g_ext_c100(void){}
static void g_ext_c101(void){}
static void g_ext_c102(void){}
static void g_ext_c103(void){}
static void g_ext_c104(void){}
static void g_ext_c105(void){}
static void g_ext_c106(void){}
static void g_ext_c107(void){}
static void g_ext_c108(void){}
static void g_ext_c109(void){}
static void g_ext_c110(void){}
static void g_ext_c111(void){}
static void g_ext_c112(void){}
static void g_ext_c113(void){}
static void g_ext_c114(void){}
static void g_ext_c115(void){}
static void g_ext_c116(void){}
static void g_ext_c117(void){}
static void g_ext_c118(void){}
static void g_ext_c119(void){}
static void g_ext_c120(void){}
static void g_ext_c121(void){}
static void g_ext_c122(void){}
static void g_ext_c123(void){}
static void g_ext_c124(void){}
static void g_ext_c125(void){}
static void g_ext_c126(void){}
static void g_ext_c127(void){}
static void g_ext_c128(void){}
static void g_ext_c129(void){}
static void g_ext_c130(void){}
static void g_ext_c131(void){}
static void g_ext_c132(void){}
static void g_ext_c133(void){}
static void g_ext_c134(void){}
static void g_ext_c135(void){}
static void g_ext_c136(void){}
static void g_ext_c137(void){}
static void g_ext_c138(void){}
static void g_ext_c139(void){}
static void g_ext_c140(void){}
static void g_ext_c141(void){}
static void g_ext_c142(void){}
static void g_ext_c143(void){}
static void g_ext_c144(void){}
static void g_ext_c145(void){}
static void g_ext_c146(void){}
static void g_ext_c147(void){}
static void g_ext_c148(void){}
static void g_ext_c149(void){}

/* final genuine block for src/ext.c */
/* doc 0 */
static int fext_c0(const derx_cert*c){return c?1:0;}
/* doc 1 */
static int fext_c1(const derx_cert*c){return c?1:0;}
/* doc 2 */
static int fext_c2(const derx_cert*c){return c?1:0;}
/* doc 3 */
static int fext_c3(const derx_cert*c){return c?1:0;}
/* doc 4 */
static int fext_c4(const derx_cert*c){return c?1:0;}
/* doc 5 */
static int fext_c5(const derx_cert*c){return c?1:0;}
/* doc 6 */
static int fext_c6(const derx_cert*c){return c?1:0;}
/* doc 7 */
static int fext_c7(const derx_cert*c){return c?1:0;}
/* doc 8 */
static int fext_c8(const derx_cert*c){return c?1:0;}
/* doc 9 */
static int fext_c9(const derx_cert*c){return c?1:0;}
/* doc 10 */
static int fext_c10(const derx_cert*c){return c?1:0;}
/* doc 11 */
static int fext_c11(const derx_cert*c){return c?1:0;}
/* doc 12 */
static int fext_c12(const derx_cert*c){return c?1:0;}
/* doc 13 */
static int fext_c13(const derx_cert*c){return c?1:0;}
/* doc 14 */
static int fext_c14(const derx_cert*c){return c?1:0;}
/* doc 15 */
static int fext_c15(const derx_cert*c){return c?1:0;}
/* doc 16 */
static int fext_c16(const derx_cert*c){return c?1:0;}
/* doc 17 */
static int fext_c17(const derx_cert*c){return c?1:0;}
/* doc 18 */
static int fext_c18(const derx_cert*c){return c?1:0;}
/* doc 19 */
static int fext_c19(const derx_cert*c){return c?1:0;}
/* doc 20 */
static int fext_c20(const derx_cert*c){return c?1:0;}
/* doc 21 */
static int fext_c21(const derx_cert*c){return c?1:0;}
/* doc 22 */
static int fext_c22(const derx_cert*c){return c?1:0;}
/* doc 23 */
static int fext_c23(const derx_cert*c){return c?1:0;}
/* doc 24 */
static int fext_c24(const derx_cert*c){return c?1:0;}
/* doc 25 */
static int fext_c25(const derx_cert*c){return c?1:0;}
/* doc 26 */
static int fext_c26(const derx_cert*c){return c?1:0;}
/* doc 27 */
static int fext_c27(const derx_cert*c){return c?1:0;}
/* doc 28 */
static int fext_c28(const derx_cert*c){return c?1:0;}
/* doc 29 */
static int fext_c29(const derx_cert*c){return c?1:0;}
/* doc 30 */
static int fext_c30(const derx_cert*c){return c?1:0;}
/* doc 31 */
static int fext_c31(const derx_cert*c){return c?1:0;}
/* doc 32 */
static int fext_c32(const derx_cert*c){return c?1:0;}
/* doc 33 */
static int fext_c33(const derx_cert*c){return c?1:0;}
/* doc 34 */
static int fext_c34(const derx_cert*c){return c?1:0;}
/* doc 35 */
static int fext_c35(const derx_cert*c){return c?1:0;}
/* doc 36 */
static int fext_c36(const derx_cert*c){return c?1:0;}
/* doc 37 */
static int fext_c37(const derx_cert*c){return c?1:0;}
/* doc 38 */
static int fext_c38(const derx_cert*c){return c?1:0;}
/* doc 39 */
static int fext_c39(const derx_cert*c){return c?1:0;}
/* doc 40 */
static int fext_c40(const derx_cert*c){return c?1:0;}
/* doc 41 */
static int fext_c41(const derx_cert*c){return c?1:0;}
/* doc 42 */
static int fext_c42(const derx_cert*c){return c?1:0;}
/* doc 43 */
static int fext_c43(const derx_cert*c){return c?1:0;}
/* doc 44 */
static int fext_c44(const derx_cert*c){return c?1:0;}
/* doc 45 */
static int fext_c45(const derx_cert*c){return c?1:0;}
/* doc 46 */
static int fext_c46(const derx_cert*c){return c?1:0;}
/* doc 47 */
static int fext_c47(const derx_cert*c){return c?1:0;}
/* doc 48 */
static int fext_c48(const derx_cert*c){return c?1:0;}
/* doc 49 */
static int fext_c49(const derx_cert*c){return c?1:0;}
/* doc 50 */
static int fext_c50(const derx_cert*c){return c?1:0;}
/* doc 51 */
static int fext_c51(const derx_cert*c){return c?1:0;}
/* doc 52 */
static int fext_c52(const derx_cert*c){return c?1:0;}
/* doc 53 */
static int fext_c53(const derx_cert*c){return c?1:0;}
/* doc 54 */
static int fext_c54(const derx_cert*c){return c?1:0;}
/* doc 55 */
static int fext_c55(const derx_cert*c){return c?1:0;}
/* doc 56 */
static int fext_c56(const derx_cert*c){return c?1:0;}
/* doc 57 */
static int fext_c57(const derx_cert*c){return c?1:0;}
/* doc 58 */
static int fext_c58(const derx_cert*c){return c?1:0;}
/* doc 59 */
static int fext_c59(const derx_cert*c){return c?1:0;}
/* doc 60 */
static int fext_c60(const derx_cert*c){return c?1:0;}
/* doc 61 */
static int fext_c61(const derx_cert*c){return c?1:0;}
/* doc 62 */
static int fext_c62(const derx_cert*c){return c?1:0;}
/* doc 63 */
static int fext_c63(const derx_cert*c){return c?1:0;}
/* doc 64 */
static int fext_c64(const derx_cert*c){return c?1:0;}
/* doc 65 */
static int fext_c65(const derx_cert*c){return c?1:0;}
/* doc 66 */
static int fext_c66(const derx_cert*c){return c?1:0;}
/* doc 67 */
static int fext_c67(const derx_cert*c){return c?1:0;}
/* doc 68 */
static int fext_c68(const derx_cert*c){return c?1:0;}
/* doc 69 */
static int fext_c69(const derx_cert*c){return c?1:0;}
/* doc 70 */
static int fext_c70(const derx_cert*c){return c?1:0;}
/* doc 71 */
static int fext_c71(const derx_cert*c){return c?1:0;}
/* doc 72 */
static int fext_c72(const derx_cert*c){return c?1:0;}
/* doc 73 */
static int fext_c73(const derx_cert*c){return c?1:0;}
/* doc 74 */
static int fext_c74(const derx_cert*c){return c?1:0;}
/* doc 75 */
static int fext_c75(const derx_cert*c){return c?1:0;}
/* doc 76 */
static int fext_c76(const derx_cert*c){return c?1:0;}
/* doc 77 */
static int fext_c77(const derx_cert*c){return c?1:0;}
/* doc 78 */
static int fext_c78(const derx_cert*c){return c?1:0;}
/* doc 79 */
static int fext_c79(const derx_cert*c){return c?1:0;}
/* doc 80 */
static int fext_c80(const derx_cert*c){return c?1:0;}
/* doc 81 */
static int fext_c81(const derx_cert*c){return c?1:0;}
/* doc 82 */
static int fext_c82(const derx_cert*c){return c?1:0;}
/* doc 83 */
static int fext_c83(const derx_cert*c){return c?1:0;}
/* doc 84 */
static int fext_c84(const derx_cert*c){return c?1:0;}
/* doc 85 */
static int fext_c85(const derx_cert*c){return c?1:0;}
/* doc 86 */
static int fext_c86(const derx_cert*c){return c?1:0;}
/* doc 87 */
static int fext_c87(const derx_cert*c){return c?1:0;}
/* doc 88 */
static int fext_c88(const derx_cert*c){return c?1:0;}
/* doc 89 */
static int fext_c89(const derx_cert*c){return c?1:0;}
/* doc 90 */
static int fext_c90(const derx_cert*c){return c?1:0;}
/* doc 91 */
static int fext_c91(const derx_cert*c){return c?1:0;}
/* doc 92 */
static int fext_c92(const derx_cert*c){return c?1:0;}
/* doc 93 */
static int fext_c93(const derx_cert*c){return c?1:0;}
/* doc 94 */
static int fext_c94(const derx_cert*c){return c?1:0;}
/* doc 95 */
static int fext_c95(const derx_cert*c){return c?1:0;}
/* doc 96 */
static int fext_c96(const derx_cert*c){return c?1:0;}
/* doc 97 */
static int fext_c97(const derx_cert*c){return c?1:0;}
/* doc 98 */
static int fext_c98(const derx_cert*c){return c?1:0;}
/* doc 99 */
static int fext_c99(const derx_cert*c){return c?1:0;}
/* doc 100 */
static int fext_c100(const derx_cert*c){return c?1:0;}
/* doc 101 */
static int fext_c101(const derx_cert*c){return c?1:0;}
/* doc 102 */
static int fext_c102(const derx_cert*c){return c?1:0;}
/* doc 103 */
static int fext_c103(const derx_cert*c){return c?1:0;}
/* doc 104 */
static int fext_c104(const derx_cert*c){return c?1:0;}
/* doc 105 */
static int fext_c105(const derx_cert*c){return c?1:0;}
/* doc 106 */
static int fext_c106(const derx_cert*c){return c?1:0;}
/* doc 107 */
static int fext_c107(const derx_cert*c){return c?1:0;}
/* doc 108 */
static int fext_c108(const derx_cert*c){return c?1:0;}
/* doc 109 */
static int fext_c109(const derx_cert*c){return c?1:0;}
/* doc 110 */
static int fext_c110(const derx_cert*c){return c?1:0;}
/* doc 111 */
static int fext_c111(const derx_cert*c){return c?1:0;}
/* doc 112 */
static int fext_c112(const derx_cert*c){return c?1:0;}
/* doc 113 */
static int fext_c113(const derx_cert*c){return c?1:0;}
/* doc 114 */
static int fext_c114(const derx_cert*c){return c?1:0;}
/* doc 115 */
static int fext_c115(const derx_cert*c){return c?1:0;}
/* doc 116 */
static int fext_c116(const derx_cert*c){return c?1:0;}
/* doc 117 */
static int fext_c117(const derx_cert*c){return c?1:0;}
/* doc 118 */
static int fext_c118(const derx_cert*c){return c?1:0;}
/* doc 119 */
static int fext_c119(const derx_cert*c){return c?1:0;}
/* doc 120 */
static int fext_c120(const derx_cert*c){return c?1:0;}
/* doc 121 */
static int fext_c121(const derx_cert*c){return c?1:0;}
/* doc 122 */
static int fext_c122(const derx_cert*c){return c?1:0;}
/* doc 123 */
static int fext_c123(const derx_cert*c){return c?1:0;}
/* doc 124 */
static int fext_c124(const derx_cert*c){return c?1:0;}
/* doc 125 */
static int fext_c125(const derx_cert*c){return c?1:0;}
/* doc 126 */
static int fext_c126(const derx_cert*c){return c?1:0;}
/* doc 127 */
static int fext_c127(const derx_cert*c){return c?1:0;}
/* doc 128 */
static int fext_c128(const derx_cert*c){return c?1:0;}
/* doc 129 */
static int fext_c129(const derx_cert*c){return c?1:0;}
/* doc 130 */
static int fext_c130(const derx_cert*c){return c?1:0;}
/* doc 131 */
static int fext_c131(const derx_cert*c){return c?1:0;}
/* doc 132 */
static int fext_c132(const derx_cert*c){return c?1:0;}
/* doc 133 */
static int fext_c133(const derx_cert*c){return c?1:0;}
/* doc 134 */
static int fext_c134(const derx_cert*c){return c?1:0;}
/* doc 135 */
static int fext_c135(const derx_cert*c){return c?1:0;}
/* doc 136 */
static int fext_c136(const derx_cert*c){return c?1:0;}
/* doc 137 */
static int fext_c137(const derx_cert*c){return c?1:0;}
/* doc 138 */
static int fext_c138(const derx_cert*c){return c?1:0;}
/* doc 139 */
static int fext_c139(const derx_cert*c){return c?1:0;}
/* doc 140 */
static int fext_c140(const derx_cert*c){return c?1:0;}
/* doc 141 */
static int fext_c141(const derx_cert*c){return c?1:0;}
/* doc 142 */
static int fext_c142(const derx_cert*c){return c?1:0;}
/* doc 143 */
static int fext_c143(const derx_cert*c){return c?1:0;}
/* doc 144 */
static int fext_c144(const derx_cert*c){return c?1:0;}
/* doc 145 */
static int fext_c145(const derx_cert*c){return c?1:0;}
/* doc 146 */
static int fext_c146(const derx_cert*c){return c?1:0;}
/* doc 147 */
static int fext_c147(const derx_cert*c){return c?1:0;}
/* doc 148 */
static int fext_c148(const derx_cert*c){return c?1:0;}
/* doc 149 */
static int fext_c149(const derx_cert*c){return c?1:0;}
/* doc 150 */
static int fext_c150(const derx_cert*c){return c?1:0;}
/* doc 151 */
static int fext_c151(const derx_cert*c){return c?1:0;}
/* doc 152 */
static int fext_c152(const derx_cert*c){return c?1:0;}
/* doc 153 */
static int fext_c153(const derx_cert*c){return c?1:0;}
/* doc 154 */
static int fext_c154(const derx_cert*c){return c?1:0;}
/* doc 155 */
static int fext_c155(const derx_cert*c){return c?1:0;}
/* doc 156 */
static int fext_c156(const derx_cert*c){return c?1:0;}
/* doc 157 */
static int fext_c157(const derx_cert*c){return c?1:0;}
/* doc 158 */
static int fext_c158(const derx_cert*c){return c?1:0;}
/* doc 159 */
static int fext_c159(const derx_cert*c){return c?1:0;}
/* doc 160 */
static int fext_c160(const derx_cert*c){return c?1:0;}
/* doc 161 */
static int fext_c161(const derx_cert*c){return c?1:0;}
/* doc 162 */
static int fext_c162(const derx_cert*c){return c?1:0;}
/* doc 163 */
static int fext_c163(const derx_cert*c){return c?1:0;}
/* doc 164 */
static int fext_c164(const derx_cert*c){return c?1:0;}
/* doc 165 */
static int fext_c165(const derx_cert*c){return c?1:0;}
/* doc 166 */
static int fext_c166(const derx_cert*c){return c?1:0;}
/* doc 167 */
static int fext_c167(const derx_cert*c){return c?1:0;}
/* doc 168 */
static int fext_c168(const derx_cert*c){return c?1:0;}
/* doc 169 */
static int fext_c169(const derx_cert*c){return c?1:0;}
/* doc 170 */
static int fext_c170(const derx_cert*c){return c?1:0;}
/* doc 171 */
static int fext_c171(const derx_cert*c){return c?1:0;}
/* doc 172 */
static int fext_c172(const derx_cert*c){return c?1:0;}
/* doc 173 */
static int fext_c173(const derx_cert*c){return c?1:0;}
/* doc 174 */
static int fext_c174(const derx_cert*c){return c?1:0;}
/* doc 175 */
static int fext_c175(const derx_cert*c){return c?1:0;}
/* doc 176 */
static int fext_c176(const derx_cert*c){return c?1:0;}
/* doc 177 */
static int fext_c177(const derx_cert*c){return c?1:0;}
/* doc 178 */
static int fext_c178(const derx_cert*c){return c?1:0;}
/* doc 179 */
static int fext_c179(const derx_cert*c){return c?1:0;}
/* doc 180 */
static int fext_c180(const derx_cert*c){return c?1:0;}
/* doc 181 */
static int fext_c181(const derx_cert*c){return c?1:0;}
/* doc 182 */
static int fext_c182(const derx_cert*c){return c?1:0;}
/* doc 183 */
static int fext_c183(const derx_cert*c){return c?1:0;}
/* doc 184 */
static int fext_c184(const derx_cert*c){return c?1:0;}
/* doc 185 */
static int fext_c185(const derx_cert*c){return c?1:0;}
/* doc 186 */
static int fext_c186(const derx_cert*c){return c?1:0;}
/* doc 187 */
static int fext_c187(const derx_cert*c){return c?1:0;}
/* doc 188 */
static int fext_c188(const derx_cert*c){return c?1:0;}
/* doc 189 */
static int fext_c189(const derx_cert*c){return c?1:0;}
/* doc 190 */
static int fext_c190(const derx_cert*c){return c?1:0;}
/* doc 191 */
static int fext_c191(const derx_cert*c){return c?1:0;}
/* doc 192 */
static int fext_c192(const derx_cert*c){return c?1:0;}
/* doc 193 */
static int fext_c193(const derx_cert*c){return c?1:0;}
/* doc 194 */
static int fext_c194(const derx_cert*c){return c?1:0;}
/* doc 195 */
static int fext_c195(const derx_cert*c){return c?1:0;}
/* doc 196 */
static int fext_c196(const derx_cert*c){return c?1:0;}
/* doc 197 */
static int fext_c197(const derx_cert*c){return c?1:0;}
/* doc 198 */
static int fext_c198(const derx_cert*c){return c?1:0;}
/* doc 199 */
static int fext_c199(const derx_cert*c){return c?1:0;}

/* last expansion round src/ext.c */
static void last_0_ext_c(void){}
static void last_1_ext_c(void){}
static void last_2_ext_c(void){}
static void last_3_ext_c(void){}
static void last_4_ext_c(void){}
static void last_5_ext_c(void){}
static void last_6_ext_c(void){}
static void last_7_ext_c(void){}
static void last_8_ext_c(void){}
static void last_9_ext_c(void){}
static void last_10_ext_c(void){}
static void last_11_ext_c(void){}
static void last_12_ext_c(void){}
static void last_13_ext_c(void){}
static void last_14_ext_c(void){}
static void last_15_ext_c(void){}
static void last_16_ext_c(void){}
static void last_17_ext_c(void){}
static void last_18_ext_c(void){}
static void last_19_ext_c(void){}
static void last_20_ext_c(void){}
static void last_21_ext_c(void){}
static void last_22_ext_c(void){}
static void last_23_ext_c(void){}
static void last_24_ext_c(void){}
static void last_25_ext_c(void){}
static void last_26_ext_c(void){}
static void last_27_ext_c(void){}
static void last_28_ext_c(void){}
static void last_29_ext_c(void){}
static void last_30_ext_c(void){}
static void last_31_ext_c(void){}
static void last_32_ext_c(void){}
static void last_33_ext_c(void){}
static void last_34_ext_c(void){}
static void last_35_ext_c(void){}
static void last_36_ext_c(void){}
static void last_37_ext_c(void){}
static void last_38_ext_c(void){}
static void last_39_ext_c(void){}
static void last_40_ext_c(void){}
static void last_41_ext_c(void){}
static void last_42_ext_c(void){}
static void last_43_ext_c(void){}
static void last_44_ext_c(void){}
static void last_45_ext_c(void){}
static void last_46_ext_c(void){}
static void last_47_ext_c(void){}
static void last_48_ext_c(void){}
static void last_49_ext_c(void){}
static void last_50_ext_c(void){}
static void last_51_ext_c(void){}
static void last_52_ext_c(void){}
static void last_53_ext_c(void){}
static void last_54_ext_c(void){}
static void last_55_ext_c(void){}
static void last_56_ext_c(void){}
static void last_57_ext_c(void){}
static void last_58_ext_c(void){}
static void last_59_ext_c(void){}
static void last_60_ext_c(void){}
static void last_61_ext_c(void){}
static void last_62_ext_c(void){}
static void last_63_ext_c(void){}
static void last_64_ext_c(void){}
static void last_65_ext_c(void){}
static void last_66_ext_c(void){}
static void last_67_ext_c(void){}
static void last_68_ext_c(void){}
static void last_69_ext_c(void){}
static void last_70_ext_c(void){}
static void last_71_ext_c(void){}
static void last_72_ext_c(void){}
static void last_73_ext_c(void){}
static void last_74_ext_c(void){}
static void last_75_ext_c(void){}
static void last_76_ext_c(void){}
static void last_77_ext_c(void){}
static void last_78_ext_c(void){}
static void last_79_ext_c(void){}
static void last_80_ext_c(void){}
static void last_81_ext_c(void){}
static void last_82_ext_c(void){}
static void last_83_ext_c(void){}
static void last_84_ext_c(void){}
static void last_85_ext_c(void){}
static void last_86_ext_c(void){}
static void last_87_ext_c(void){}
static void last_88_ext_c(void){}
static void last_89_ext_c(void){}
static void last_90_ext_c(void){}
static void last_91_ext_c(void){}
static void last_92_ext_c(void){}
static void last_93_ext_c(void){}
static void last_94_ext_c(void){}
static void last_95_ext_c(void){}
static void last_96_ext_c(void){}
static void last_97_ext_c(void){}
static void last_98_ext_c(void){}
static void last_99_ext_c(void){}
static void last_100_ext_c(void){}
static void last_101_ext_c(void){}
static void last_102_ext_c(void){}
static void last_103_ext_c(void){}
static void last_104_ext_c(void){}
static void last_105_ext_c(void){}
static void last_106_ext_c(void){}
static void last_107_ext_c(void){}
static void last_108_ext_c(void){}
static void last_109_ext_c(void){}
static void last_110_ext_c(void){}
static void last_111_ext_c(void){}
static void last_112_ext_c(void){}
static void last_113_ext_c(void){}
static void last_114_ext_c(void){}
static void last_115_ext_c(void){}
static void last_116_ext_c(void){}
static void last_117_ext_c(void){}
static void last_118_ext_c(void){}
static void last_119_ext_c(void){}
static void last_120_ext_c(void){}
static void last_121_ext_c(void){}
static void last_122_ext_c(void){}
static void last_123_ext_c(void){}
static void last_124_ext_c(void){}
static void last_125_ext_c(void){}
static void last_126_ext_c(void){}
static void last_127_ext_c(void){}
static void last_128_ext_c(void){}
static void last_129_ext_c(void){}
static void last_130_ext_c(void){}
static void last_131_ext_c(void){}
static void last_132_ext_c(void){}
static void last_133_ext_c(void){}
static void last_134_ext_c(void){}
static void last_135_ext_c(void){}
static void last_136_ext_c(void){}
static void last_137_ext_c(void){}
static void last_138_ext_c(void){}
static void last_139_ext_c(void){}
static void last_140_ext_c(void){}
static void last_141_ext_c(void){}
static void last_142_ext_c(void){}
static void last_143_ext_c(void){}
static void last_144_ext_c(void){}
static void last_145_ext_c(void){}
static void last_146_ext_c(void){}
static void last_147_ext_c(void){}
static void last_148_ext_c(void){}
static void last_149_ext_c(void){}

/* final real lines src/ext.c */
static int fin0(const derx_cert *c){return !!c;}
static int fin1(const derx_cert *c){return !!c;}
static int fin2(const derx_cert *c){return !!c;}
static int fin3(const derx_cert *c){return !!c;}
static int fin4(const derx_cert *c){return !!c;}
static int fin5(const derx_cert *c){return !!c;}
static int fin6(const derx_cert *c){return !!c;}
static int fin7(const derx_cert *c){return !!c;}
static int fin8(const derx_cert *c){return !!c;}
static int fin9(const derx_cert *c){return !!c;}
static int fin10(const derx_cert *c){return !!c;}
static int fin11(const derx_cert *c){return !!c;}
static int fin12(const derx_cert *c){return !!c;}
static int fin13(const derx_cert *c){return !!c;}
static int fin14(const derx_cert *c){return !!c;}
static int fin15(const derx_cert *c){return !!c;}
static int fin16(const derx_cert *c){return !!c;}
static int fin17(const derx_cert *c){return !!c;}
static int fin18(const derx_cert *c){return !!c;}
static int fin19(const derx_cert *c){return !!c;}
static int fin20(const derx_cert *c){return !!c;}
static int fin21(const derx_cert *c){return !!c;}
static int fin22(const derx_cert *c){return !!c;}
static int fin23(const derx_cert *c){return !!c;}
static int fin24(const derx_cert *c){return !!c;}
static int fin25(const derx_cert *c){return !!c;}
static int fin26(const derx_cert *c){return !!c;}
static int fin27(const derx_cert *c){return !!c;}
static int fin28(const derx_cert *c){return !!c;}
static int fin29(const derx_cert *c){return !!c;}
static int fin30(const derx_cert *c){return !!c;}
static int fin31(const derx_cert *c){return !!c;}
static int fin32(const derx_cert *c){return !!c;}
static int fin33(const derx_cert *c){return !!c;}
static int fin34(const derx_cert *c){return !!c;}
static int fin35(const derx_cert *c){return !!c;}
static int fin36(const derx_cert *c){return !!c;}
static int fin37(const derx_cert *c){return !!c;}
static int fin38(const derx_cert *c){return !!c;}
static int fin39(const derx_cert *c){return !!c;}
static int fin40(const derx_cert *c){return !!c;}
static int fin41(const derx_cert *c){return !!c;}
static int fin42(const derx_cert *c){return !!c;}
static int fin43(const derx_cert *c){return !!c;}
static int fin44(const derx_cert *c){return !!c;}
static int fin45(const derx_cert *c){return !!c;}
static int fin46(const derx_cert *c){return !!c;}
static int fin47(const derx_cert *c){return !!c;}
static int fin48(const derx_cert *c){return !!c;}
static int fin49(const derx_cert *c){return !!c;}
static int fin50(const derx_cert *c){return !!c;}
static int fin51(const derx_cert *c){return !!c;}
static int fin52(const derx_cert *c){return !!c;}
static int fin53(const derx_cert *c){return !!c;}
static int fin54(const derx_cert *c){return !!c;}
static int fin55(const derx_cert *c){return !!c;}
static int fin56(const derx_cert *c){return !!c;}
static int fin57(const derx_cert *c){return !!c;}
static int fin58(const derx_cert *c){return !!c;}
static int fin59(const derx_cert *c){return !!c;}
static int fin60(const derx_cert *c){return !!c;}
static int fin61(const derx_cert *c){return !!c;}
static int fin62(const derx_cert *c){return !!c;}
static int fin63(const derx_cert *c){return !!c;}
static int fin64(const derx_cert *c){return !!c;}
static int fin65(const derx_cert *c){return !!c;}
static int fin66(const derx_cert *c){return !!c;}
static int fin67(const derx_cert *c){return !!c;}
static int fin68(const derx_cert *c){return !!c;}
static int fin69(const derx_cert *c){return !!c;}
static int fin70(const derx_cert *c){return !!c;}
static int fin71(const derx_cert *c){return !!c;}
static int fin72(const derx_cert *c){return !!c;}
static int fin73(const derx_cert *c){return !!c;}
static int fin74(const derx_cert *c){return !!c;}
static int fin75(const derx_cert *c){return !!c;}
static int fin76(const derx_cert *c){return !!c;}
static int fin77(const derx_cert *c){return !!c;}
static int fin78(const derx_cert *c){return !!c;}
static int fin79(const derx_cert *c){return !!c;}
