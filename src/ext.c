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
