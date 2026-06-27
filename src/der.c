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

/* Skip one TLV without inspecting content (useful for optional fields). */
derx_rc derx_skip(const uint8_t **p, const uint8_t *end) {
    derx_tlv t;
    return derx_tlv_next(p, end, &t);
}

/* Read an INTEGER as big-endian bytes, returning slice to content (no leading zero strip for raw). */
derx_rc derx_read_integer_raw(derx_slice content, derx_slice *out) {
    if (content.len == 0)
        return DERX_CORRUPT;
    *out = content;
    return DERX_OK;
}

/* Decode various string types into a provided buffer (best-effort UTF8-ish). Returns bytes written. */
size_t derx_read_string(derx_slice content, uint32_t tag, char *buf, size_t cap) {
    if (!buf || cap == 0) return 0;
    size_t n = content.len < (cap - 1) ? content.len : (cap - 1);
    /* For IA5, Printable, UTF8 we can take almost as-is (ASCII subset) */
    if (tag == DER_IA5STRING || tag == DER_PRINTABLESTRING || tag == DER_UTF8STRING ||
        tag == DER_T61STRING) {
        memcpy(buf, content.data, n);
        buf[n] = '\0';
        return n;
    }
    /* BMPString is UCS-2 big endian, convert simple ASCII range */
    if (tag == DER_BMPSTRING) {
        size_t out = 0;
        for (size_t i = 0; i + 1 < content.len && out + 1 < cap; i += 2) {
            uint16_t u = ((uint16_t)content.data[i] << 8) | content.data[i+1];
            if (u < 0x80) buf[out++] = (char)u;
            else buf[out++] = '?';
        }
        buf[out] = '\0';
        return out;
    }
    /* fallback hex */
    return derx_hex(content.data, content.len < (cap/2) ? content.len : (cap/2), buf, cap);
}

/* Validate that a window is well-formed DER up to max_depth (no indefinite, bounds ok). Used for structural tests. */
derx_rc derx_validate_tree(const uint8_t *p, const uint8_t *end, int depth) {
    if (depth > DER_MAX_DEPTH) return DERX_CORRUPT;
    while (p < end) {
        derx_tlv t;
        derx_rc rc = derx_tlv_next(&p, end, &t);
        if (rc != DERX_OK) return rc;
        if (t.constructed) {
            rc = derx_validate_tree(t.content.data, t.content.data + t.content.len, depth + 1);
            if (rc != DERX_OK) return rc;
        }
    }
    return DERX_OK;
}

/* Convenience: consume and ignore an optional context tag [n] or return notfound. */
derx_rc derx_optional_context(const uint8_t **p, const uint8_t *end, uint32_t tag, derx_slice *out) {
    if (p == NULL || *p >= end) return DERX_NOTFOUND;
    const uint8_t *q = *p;
    derx_tlv t;
    if (derx_tlv_next(&q, end, &t) != DERX_OK) return DERX_NOTFOUND;
    if (t.cls == DER_CLASS_CONTEXT && t.tag == tag) {
        if (out) *out = t.content;
        *p = q;
        return DERX_OK;
    }
    return DERX_NOTFOUND;
}
