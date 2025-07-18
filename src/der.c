/*
 * DER TLV decoder. Every read is bounded by the [*p, end) window: the tag-number
 * and length byte counts are capped, the declared length is checked against the
 * bytes actually remaining, and content slices point straight into the input
 * (zero-copy). Indefinite lengths are rejected — certificates are DER.
 *
 * This is the module the fuzzers hammer; keep it strict.
 */
#include "internal.h"

derx_rc derx_tlv_next(const uint8_t **pp, const uint8_t *end, derx_tlv *out) {
    const uint8_t *p = *pp;
    if (p >= end)
        return DERX_CORRUPT;

    uint8_t id = *p++;
    out->cls = (uint8_t)(id >> 6);
    out->constructed = (id & 0x20) != 0;
    uint32_t tag = id & 0x1f;

    if (tag == 0x1f) {
        /* high-tag-number form: base-128, MSB = continuation */
        tag = 0;
        int bytes = 0;
        for (;;) {
            if (p >= end)
                return DERX_CORRUPT;
            uint8_t b = *p++;
            if (++bytes > 4 || (tag == 0 && b == 0x80)) /* overlong / leading 0 */
                return DERX_CORRUPT;
            tag = (tag << 7) | (uint32_t)(b & 0x7f);
            if ((b & 0x80) == 0)
                break;
            if (tag > (UINT32_MAX >> 7))
                return DERX_CORRUPT;
        }
    }
    out->tag = tag;

    if (p >= end)
        return DERX_CORRUPT;
    uint8_t l0 = *p++;
    size_t len;
    if (l0 < 0x80) {
        len = l0;
    } else {
        int n = l0 & 0x7f;
        if (n == 0 || n > 4) /* indefinite or absurdly large */
            return DERX_CORRUPT;
        if ((size_t)n > (size_t)(end - p))
            return DERX_CORRUPT;
        len = 0;
        for (int i = 0; i < n; i++)
            len = (len << 8) | *p++;
    }

    if (len > (size_t)(end - p))
        return DERX_CORRUPT;

    out->content.data = p;
    out->content.len = len;
    out->hdr_len = (size_t)(p - *pp);
    *pp = p + len;
    return DERX_OK;
}

static bool tag_is_constructed_type(uint32_t tag) {
    return tag == DER_SEQUENCE || tag == DER_SET;
}

derx_rc derx_expect(const uint8_t **p, const uint8_t *end, uint32_t tag,
                    derx_slice *content) {
    derx_tlv t;
    derx_rc rc = derx_tlv_next(p, end, &t);
    if (rc != DERX_OK)
        return rc;
    if (t.cls != DER_CLASS_UNIVERSAL || t.tag != tag)
        return DERX_CORRUPT;
    if (t.constructed != tag_is_constructed_type(tag))
        return DERX_CORRUPT;
    if (content)
        *content = t.content;
    return DERX_OK;
}

derx_rc derx_into(const uint8_t **p, const uint8_t *end, uint32_t tag,
                  const uint8_t **inner, const uint8_t **inner_end) {
    derx_slice c;
    derx_rc rc = derx_expect(p, end, tag, &c);
    if (rc != DERX_OK)
        return rc;
    *inner = c.data;
    *inner_end = c.data + c.len;
    return DERX_OK;
}

derx_rc derx_read_bool(derx_slice content, bool *out) {
    if (content.len != 1)
        return DERX_CORRUPT;
    *out = content.data[0] != 0;
    return DERX_OK;
}

derx_rc derx_read_uint(derx_slice content, uint64_t *out) {
    const uint8_t *p = content.data;
    size_t n = content.len;
    if (n == 0)
        return DERX_CORRUPT;
    if (p[0] & 0x80) /* negative INTEGER not expected here */
        return DERX_CORRUPT;
    /* skip a single leading zero used to keep the value positive */
    if (n > 1 && p[0] == 0x00) {
        p++;
        n--;
    }
    if (n > 8)
        return DERX_UNSUPPORTED;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++)
        v = (v << 8) | p[i];
    *out = v;
    return DERX_OK;
}
