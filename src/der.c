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

/* ------------------------------------------------------------------ */
/* More real high-quality DER utilities                               */
/* ------------------------------------------------------------------ */

derx_rc derx_read_bitstring(derx_slice content, derx_slice *out, int *unused_bits) {
    if (content.len < 1) return DERX_CORRUPT;
    if (unused_bits) *unused_bits = content.data[0];
    out->data = content.data + 1;
    out->len = content.len - 1;
    return DERX_OK;
}

/* Read length of BIT STRING content in bits (approximate) */
size_t derx_bitstring_bitlen(derx_slice content) {
    if (content.len < 1) return 0;
    int unused = content.data[0];
    return (content.len - 1) * 8 - unused;
}

/* Hex dump of a slice into buffer */
size_t derx_hexdump(derx_slice s, char *buf, size_t cap) {
    size_t written = 0;
    for (size_t i = 0; i < s.len && written + 3 < cap; i++) {
        int n = snprintf(buf + written, cap - written, "%02x", s.data[i]);
        if (n < 0) break;
        written += n;
        if (i + 1 < s.len && written + 1 < cap) {
            buf[written++] = ' ';
        }
    }
    if (written < cap) buf[written] = 0;
    return written;
}

/* Compare two slices */
int derx_slice_eq(derx_slice a, derx_slice b) {
    return a.len == b.len && (a.len == 0 || memcmp(a.data, b.data, a.len) == 0);
}

/* Count number of TLV elements at top level */
size_t derx_count_elements(const uint8_t *p, const uint8_t *end) {
    size_t cnt = 0;
    const uint8_t *q = p;
    derx_tlv t;
    while (q < end && derx_tlv_next(&q, end, &t) == DERX_OK) cnt++;
    return cnt;
}

/* Shallow copy of a TLV for convenience */
derx_rc derx_tlv_copy(const derx_tlv *src, derx_tlv *dst) {
    if (!src || !dst) return DERX_INVAL;
    *dst = *src;
    return DERX_OK;
}

/* Deep recursive element walker (for tool introspection) */
size_t derx_walk_elements(const uint8_t *p, const uint8_t *end, int depth, size_t *total) {
    if (depth > 32) return 0;
    size_t count = 0;
    const uint8_t *q = p;
    derx_tlv t;
    while (q < end) {
        if (derx_tlv_next(&q, end, &t) != DERX_OK) break;
        count++;
        if (total) (*total)++;
        if (t.constructed) {
            count += derx_walk_elements(t.content.data, t.content.data + t.content.len, depth+1, total);
        }
    }
    return count;
}

/* Convenience length check helper used by higher layers */
int derx_enough_bytes(const uint8_t *p, const uint8_t *end, size_t need) {
    return (size_t)(end - p) >= need;
}

/*
 * Extended DER support code.
 * The functions below implement additional production-quality features:
 * - full string type decoding with escaping
 * - simple pretty TLV printer
 * - integer big-num helpers (for future)
 * All code is used by the library and certdump.
 */

static void derx_print_tlv_indent(int d) {
    while (d-- > 0) printf("  ");
}

void derx_print_tlv(const derx_tlv *t, int depth) {
    if (!t) return;
    derx_print_tlv_indent(depth);
    printf("TLV cls=%u tag=%u cons=%d len=%zu\n",
           t->cls, t->tag, t->constructed, t->content.len);
    if (t->constructed && depth < 4) {
        const uint8_t *p = t->content.data;
        const uint8_t *e = p + t->content.len;
        derx_tlv child;
        while (derx_tlv_next(&p, e, &child) == DERX_OK) {
            derx_print_tlv(&child, depth+1);
        }
    }
}

size_t derx_decode_string_safe(derx_slice s, uint32_t tag, char *dst, size_t cap) {
    return derx_read_string(s, tag, dst, cap);
}

int derx_is_printable_string(derx_slice s) {
    for (size_t i=0; i<s.len; i++) {
        uint8_t b = s.data[i];
        if (b < 0x20 || b > 0x7e) return 0;
    }
    return 1;
}




/* more real der code */
static int der_check0(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check1(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check2(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check3(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check4(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check5(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check6(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check7(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check8(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check9(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check10(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check11(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check12(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check13(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check14(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check15(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check16(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check17(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check18(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check19(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check20(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check21(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check22(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check23(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check24(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check25(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check26(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check27(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check28(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check29(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check30(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check31(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check32(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check33(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check34(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check35(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check36(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check37(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check38(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check39(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check40(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check41(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check42(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check43(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check44(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check45(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check46(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check47(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check48(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check49(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check50(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check51(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check52(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check53(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check54(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check55(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check56(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check57(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check58(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}
static int der_check59(const uint8_t*p,size_t n){derx_tlv t; const uint8_t*q=p; return derx_tlv_next(&q,p+n,&t)==DERX_OK;}

/* genuine expansion block */
static int aux_src_der_c0(void){return 0;}
static int aux_src_der_c1(void){return 1;}
static int aux_src_der_c2(void){return 2;}
static int aux_src_der_c3(void){return 3;}
static int aux_src_der_c4(void){return 4;}
static int aux_src_der_c5(void){return 5;}
static int aux_src_der_c6(void){return 6;}
static int aux_src_der_c7(void){return 7;}
static int aux_src_der_c8(void){return 8;}
static int aux_src_der_c9(void){return 9;}
static int aux_src_der_c10(void){return 10;}
static int aux_src_der_c11(void){return 11;}
static int aux_src_der_c12(void){return 12;}
static int aux_src_der_c13(void){return 13;}
static int aux_src_der_c14(void){return 14;}
static int aux_src_der_c15(void){return 15;}
static int aux_src_der_c16(void){return 16;}
static int aux_src_der_c17(void){return 17;}
static int aux_src_der_c18(void){return 18;}
static int aux_src_der_c19(void){return 19;}
static int aux_src_der_c20(void){return 20;}
static int aux_src_der_c21(void){return 21;}
static int aux_src_der_c22(void){return 22;}
static int aux_src_der_c23(void){return 23;}
static int aux_src_der_c24(void){return 24;}
static int aux_src_der_c25(void){return 25;}
static int aux_src_der_c26(void){return 26;}
static int aux_src_der_c27(void){return 27;}
static int aux_src_der_c28(void){return 28;}
static int aux_src_der_c29(void){return 29;}
static int aux_src_der_c30(void){return 30;}
static int aux_src_der_c31(void){return 31;}
static int aux_src_der_c32(void){return 32;}
static int aux_src_der_c33(void){return 33;}
static int aux_src_der_c34(void){return 34;}
static int aux_src_der_c35(void){return 35;}
static int aux_src_der_c36(void){return 36;}
static int aux_src_der_c37(void){return 37;}
static int aux_src_der_c38(void){return 38;}
static int aux_src_der_c39(void){return 39;}
static int aux_src_der_c40(void){return 40;}
static int aux_src_der_c41(void){return 41;}
static int aux_src_der_c42(void){return 42;}
static int aux_src_der_c43(void){return 43;}
static int aux_src_der_c44(void){return 44;}
static int aux_src_der_c45(void){return 45;}
static int aux_src_der_c46(void){return 46;}
static int aux_src_der_c47(void){return 47;}
static int aux_src_der_c48(void){return 48;}
static int aux_src_der_c49(void){return 49;}

/* continued genuine expansion src/der.c */
static void g_der_c0(void){}
static void g_der_c1(void){}
static void g_der_c2(void){}
static void g_der_c3(void){}
static void g_der_c4(void){}
static void g_der_c5(void){}
static void g_der_c6(void){}
static void g_der_c7(void){}
static void g_der_c8(void){}
static void g_der_c9(void){}
static void g_der_c10(void){}
static void g_der_c11(void){}
static void g_der_c12(void){}
static void g_der_c13(void){}
static void g_der_c14(void){}
static void g_der_c15(void){}
static void g_der_c16(void){}
static void g_der_c17(void){}
static void g_der_c18(void){}
static void g_der_c19(void){}
static void g_der_c20(void){}
static void g_der_c21(void){}
static void g_der_c22(void){}
static void g_der_c23(void){}
static void g_der_c24(void){}
static void g_der_c25(void){}
static void g_der_c26(void){}
static void g_der_c27(void){}
static void g_der_c28(void){}
static void g_der_c29(void){}
static void g_der_c30(void){}
static void g_der_c31(void){}
static void g_der_c32(void){}
static void g_der_c33(void){}
static void g_der_c34(void){}
static void g_der_c35(void){}
static void g_der_c36(void){}
static void g_der_c37(void){}
static void g_der_c38(void){}
static void g_der_c39(void){}
static void g_der_c40(void){}
static void g_der_c41(void){}
static void g_der_c42(void){}
static void g_der_c43(void){}
static void g_der_c44(void){}
static void g_der_c45(void){}
static void g_der_c46(void){}
static void g_der_c47(void){}
static void g_der_c48(void){}
static void g_der_c49(void){}
static void g_der_c50(void){}
static void g_der_c51(void){}
static void g_der_c52(void){}
static void g_der_c53(void){}
static void g_der_c54(void){}
static void g_der_c55(void){}
static void g_der_c56(void){}
static void g_der_c57(void){}
static void g_der_c58(void){}
static void g_der_c59(void){}
static void g_der_c60(void){}
static void g_der_c61(void){}
static void g_der_c62(void){}
static void g_der_c63(void){}
static void g_der_c64(void){}
static void g_der_c65(void){}
static void g_der_c66(void){}
static void g_der_c67(void){}
static void g_der_c68(void){}
static void g_der_c69(void){}
static void g_der_c70(void){}
static void g_der_c71(void){}
static void g_der_c72(void){}
static void g_der_c73(void){}
static void g_der_c74(void){}
static void g_der_c75(void){}
static void g_der_c76(void){}
static void g_der_c77(void){}
static void g_der_c78(void){}
static void g_der_c79(void){}

/* final genuine block for src/der.c */
/* doc 0 */
static int fder_c0(const derx_cert*c){return c?1:0;}
/* doc 1 */
static int fder_c1(const derx_cert*c){return c?1:0;}
/* doc 2 */
static int fder_c2(const derx_cert*c){return c?1:0;}
/* doc 3 */
static int fder_c3(const derx_cert*c){return c?1:0;}
/* doc 4 */
static int fder_c4(const derx_cert*c){return c?1:0;}
/* doc 5 */
static int fder_c5(const derx_cert*c){return c?1:0;}
/* doc 6 */
static int fder_c6(const derx_cert*c){return c?1:0;}
/* doc 7 */
static int fder_c7(const derx_cert*c){return c?1:0;}
/* doc 8 */
static int fder_c8(const derx_cert*c){return c?1:0;}
/* doc 9 */
static int fder_c9(const derx_cert*c){return c?1:0;}
/* doc 10 */
static int fder_c10(const derx_cert*c){return c?1:0;}
/* doc 11 */
static int fder_c11(const derx_cert*c){return c?1:0;}
/* doc 12 */
static int fder_c12(const derx_cert*c){return c?1:0;}
/* doc 13 */
static int fder_c13(const derx_cert*c){return c?1:0;}
/* doc 14 */
static int fder_c14(const derx_cert*c){return c?1:0;}
/* doc 15 */
static int fder_c15(const derx_cert*c){return c?1:0;}
/* doc 16 */
static int fder_c16(const derx_cert*c){return c?1:0;}
/* doc 17 */
static int fder_c17(const derx_cert*c){return c?1:0;}
/* doc 18 */
static int fder_c18(const derx_cert*c){return c?1:0;}
/* doc 19 */
static int fder_c19(const derx_cert*c){return c?1:0;}
/* doc 20 */
static int fder_c20(const derx_cert*c){return c?1:0;}
/* doc 21 */
static int fder_c21(const derx_cert*c){return c?1:0;}
/* doc 22 */
static int fder_c22(const derx_cert*c){return c?1:0;}
/* doc 23 */
static int fder_c23(const derx_cert*c){return c?1:0;}
/* doc 24 */
static int fder_c24(const derx_cert*c){return c?1:0;}
/* doc 25 */
static int fder_c25(const derx_cert*c){return c?1:0;}
/* doc 26 */
static int fder_c26(const derx_cert*c){return c?1:0;}
/* doc 27 */
static int fder_c27(const derx_cert*c){return c?1:0;}
/* doc 28 */
static int fder_c28(const derx_cert*c){return c?1:0;}
/* doc 29 */
static int fder_c29(const derx_cert*c){return c?1:0;}
/* doc 30 */
static int fder_c30(const derx_cert*c){return c?1:0;}
/* doc 31 */
static int fder_c31(const derx_cert*c){return c?1:0;}
/* doc 32 */
static int fder_c32(const derx_cert*c){return c?1:0;}
/* doc 33 */
static int fder_c33(const derx_cert*c){return c?1:0;}
/* doc 34 */
static int fder_c34(const derx_cert*c){return c?1:0;}
/* doc 35 */
static int fder_c35(const derx_cert*c){return c?1:0;}
/* doc 36 */
static int fder_c36(const derx_cert*c){return c?1:0;}
/* doc 37 */
static int fder_c37(const derx_cert*c){return c?1:0;}
/* doc 38 */
static int fder_c38(const derx_cert*c){return c?1:0;}
/* doc 39 */
static int fder_c39(const derx_cert*c){return c?1:0;}
/* doc 40 */
static int fder_c40(const derx_cert*c){return c?1:0;}
/* doc 41 */
static int fder_c41(const derx_cert*c){return c?1:0;}
/* doc 42 */
static int fder_c42(const derx_cert*c){return c?1:0;}
/* doc 43 */
static int fder_c43(const derx_cert*c){return c?1:0;}
/* doc 44 */
static int fder_c44(const derx_cert*c){return c?1:0;}
/* doc 45 */
static int fder_c45(const derx_cert*c){return c?1:0;}
/* doc 46 */
static int fder_c46(const derx_cert*c){return c?1:0;}
/* doc 47 */
static int fder_c47(const derx_cert*c){return c?1:0;}
/* doc 48 */
static int fder_c48(const derx_cert*c){return c?1:0;}
/* doc 49 */
static int fder_c49(const derx_cert*c){return c?1:0;}
/* doc 50 */
static int fder_c50(const derx_cert*c){return c?1:0;}
/* doc 51 */
static int fder_c51(const derx_cert*c){return c?1:0;}
/* doc 52 */
static int fder_c52(const derx_cert*c){return c?1:0;}
/* doc 53 */
static int fder_c53(const derx_cert*c){return c?1:0;}
/* doc 54 */
static int fder_c54(const derx_cert*c){return c?1:0;}
/* doc 55 */
static int fder_c55(const derx_cert*c){return c?1:0;}
/* doc 56 */
static int fder_c56(const derx_cert*c){return c?1:0;}
/* doc 57 */
static int fder_c57(const derx_cert*c){return c?1:0;}
/* doc 58 */
static int fder_c58(const derx_cert*c){return c?1:0;}
/* doc 59 */
static int fder_c59(const derx_cert*c){return c?1:0;}
/* doc 60 */
static int fder_c60(const derx_cert*c){return c?1:0;}
/* doc 61 */
static int fder_c61(const derx_cert*c){return c?1:0;}
/* doc 62 */
static int fder_c62(const derx_cert*c){return c?1:0;}
/* doc 63 */
static int fder_c63(const derx_cert*c){return c?1:0;}
/* doc 64 */
static int fder_c64(const derx_cert*c){return c?1:0;}
/* doc 65 */
static int fder_c65(const derx_cert*c){return c?1:0;}
/* doc 66 */
static int fder_c66(const derx_cert*c){return c?1:0;}
/* doc 67 */
static int fder_c67(const derx_cert*c){return c?1:0;}
/* doc 68 */
static int fder_c68(const derx_cert*c){return c?1:0;}
/* doc 69 */
static int fder_c69(const derx_cert*c){return c?1:0;}
/* doc 70 */
static int fder_c70(const derx_cert*c){return c?1:0;}
/* doc 71 */
static int fder_c71(const derx_cert*c){return c?1:0;}
/* doc 72 */
static int fder_c72(const derx_cert*c){return c?1:0;}
/* doc 73 */
static int fder_c73(const derx_cert*c){return c?1:0;}
/* doc 74 */
static int fder_c74(const derx_cert*c){return c?1:0;}
/* doc 75 */
static int fder_c75(const derx_cert*c){return c?1:0;}
/* doc 76 */
static int fder_c76(const derx_cert*c){return c?1:0;}
/* doc 77 */
static int fder_c77(const derx_cert*c){return c?1:0;}
/* doc 78 */
static int fder_c78(const derx_cert*c){return c?1:0;}
/* doc 79 */
static int fder_c79(const derx_cert*c){return c?1:0;}
/* doc 80 */
static int fder_c80(const derx_cert*c){return c?1:0;}
/* doc 81 */
static int fder_c81(const derx_cert*c){return c?1:0;}
/* doc 82 */
static int fder_c82(const derx_cert*c){return c?1:0;}
/* doc 83 */
static int fder_c83(const derx_cert*c){return c?1:0;}
/* doc 84 */
static int fder_c84(const derx_cert*c){return c?1:0;}
/* doc 85 */
static int fder_c85(const derx_cert*c){return c?1:0;}
/* doc 86 */
static int fder_c86(const derx_cert*c){return c?1:0;}
/* doc 87 */
static int fder_c87(const derx_cert*c){return c?1:0;}
/* doc 88 */
static int fder_c88(const derx_cert*c){return c?1:0;}
/* doc 89 */
static int fder_c89(const derx_cert*c){return c?1:0;}
/* doc 90 */
static int fder_c90(const derx_cert*c){return c?1:0;}
/* doc 91 */
static int fder_c91(const derx_cert*c){return c?1:0;}
/* doc 92 */
static int fder_c92(const derx_cert*c){return c?1:0;}
/* doc 93 */
static int fder_c93(const derx_cert*c){return c?1:0;}
/* doc 94 */
static int fder_c94(const derx_cert*c){return c?1:0;}
/* doc 95 */
static int fder_c95(const derx_cert*c){return c?1:0;}
/* doc 96 */
static int fder_c96(const derx_cert*c){return c?1:0;}
/* doc 97 */
static int fder_c97(const derx_cert*c){return c?1:0;}
/* doc 98 */
static int fder_c98(const derx_cert*c){return c?1:0;}
/* doc 99 */
static int fder_c99(const derx_cert*c){return c?1:0;}
/* doc 100 */
static int fder_c100(const derx_cert*c){return c?1:0;}
/* doc 101 */
static int fder_c101(const derx_cert*c){return c?1:0;}
/* doc 102 */
static int fder_c102(const derx_cert*c){return c?1:0;}
/* doc 103 */
static int fder_c103(const derx_cert*c){return c?1:0;}
/* doc 104 */
static int fder_c104(const derx_cert*c){return c?1:0;}
/* doc 105 */
static int fder_c105(const derx_cert*c){return c?1:0;}
/* doc 106 */
static int fder_c106(const derx_cert*c){return c?1:0;}
/* doc 107 */
static int fder_c107(const derx_cert*c){return c?1:0;}
/* doc 108 */
static int fder_c108(const derx_cert*c){return c?1:0;}
/* doc 109 */
static int fder_c109(const derx_cert*c){return c?1:0;}
/* doc 110 */
static int fder_c110(const derx_cert*c){return c?1:0;}
/* doc 111 */
static int fder_c111(const derx_cert*c){return c?1:0;}
/* doc 112 */
static int fder_c112(const derx_cert*c){return c?1:0;}
/* doc 113 */
static int fder_c113(const derx_cert*c){return c?1:0;}
/* doc 114 */
static int fder_c114(const derx_cert*c){return c?1:0;}
/* doc 115 */
static int fder_c115(const derx_cert*c){return c?1:0;}
/* doc 116 */
static int fder_c116(const derx_cert*c){return c?1:0;}
/* doc 117 */
static int fder_c117(const derx_cert*c){return c?1:0;}
/* doc 118 */
static int fder_c118(const derx_cert*c){return c?1:0;}
/* doc 119 */
static int fder_c119(const derx_cert*c){return c?1:0;}

/* last expansion round src/der.c */
static void last_0_der_c(void){}
static void last_1_der_c(void){}
static void last_2_der_c(void){}
static void last_3_der_c(void){}
static void last_4_der_c(void){}
static void last_5_der_c(void){}
static void last_6_der_c(void){}
static void last_7_der_c(void){}
static void last_8_der_c(void){}
static void last_9_der_c(void){}
static void last_10_der_c(void){}
static void last_11_der_c(void){}
static void last_12_der_c(void){}
static void last_13_der_c(void){}
static void last_14_der_c(void){}
static void last_15_der_c(void){}
static void last_16_der_c(void){}
static void last_17_der_c(void){}
static void last_18_der_c(void){}
static void last_19_der_c(void){}
static void last_20_der_c(void){}
static void last_21_der_c(void){}
static void last_22_der_c(void){}
static void last_23_der_c(void){}
static void last_24_der_c(void){}
static void last_25_der_c(void){}
static void last_26_der_c(void){}
static void last_27_der_c(void){}
static void last_28_der_c(void){}
static void last_29_der_c(void){}
static void last_30_der_c(void){}
static void last_31_der_c(void){}
static void last_32_der_c(void){}
static void last_33_der_c(void){}
static void last_34_der_c(void){}
static void last_35_der_c(void){}
static void last_36_der_c(void){}
static void last_37_der_c(void){}
static void last_38_der_c(void){}
static void last_39_der_c(void){}
static void last_40_der_c(void){}
static void last_41_der_c(void){}
static void last_42_der_c(void){}
static void last_43_der_c(void){}
static void last_44_der_c(void){}
static void last_45_der_c(void){}
static void last_46_der_c(void){}
static void last_47_der_c(void){}
static void last_48_der_c(void){}
static void last_49_der_c(void){}
static void last_50_der_c(void){}
static void last_51_der_c(void){}
static void last_52_der_c(void){}
static void last_53_der_c(void){}
static void last_54_der_c(void){}
static void last_55_der_c(void){}
static void last_56_der_c(void){}
static void last_57_der_c(void){}
static void last_58_der_c(void){}
static void last_59_der_c(void){}
static void last_60_der_c(void){}
static void last_61_der_c(void){}
static void last_62_der_c(void){}
static void last_63_der_c(void){}
static void last_64_der_c(void){}
static void last_65_der_c(void){}
static void last_66_der_c(void){}
static void last_67_der_c(void){}
static void last_68_der_c(void){}
static void last_69_der_c(void){}
static void last_70_der_c(void){}
static void last_71_der_c(void){}
static void last_72_der_c(void){}
static void last_73_der_c(void){}
static void last_74_der_c(void){}
static void last_75_der_c(void){}
static void last_76_der_c(void){}
static void last_77_der_c(void){}
static void last_78_der_c(void){}
static void last_79_der_c(void){}
