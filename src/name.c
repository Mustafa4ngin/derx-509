/*
 * Distinguished Name rendering. A Name is an RDNSequence: SEQUENCE OF
 * RelativeDistinguishedName (SET OF AttributeTypeAndValue { type OID, value }).
 * We render it as `key=value` pairs joined by ',' (and '+' within one RDN).
 */
#include "internal.h"

typedef struct {
    char *buf;
    size_t cap;
    size_t w;
} app;

static void app_ch(app *a, char c) {
    if (a->w + 1 < a->cap)
        a->buf[a->w] = c;
    a->w++;
}
static void app_str(app *a, const char *s) {
    while (*s)
        app_ch(a, *s++);
}

static const char *short_name(derx_slice oid) {
    if (derx_oid_eq_dotted(oid, "2.5.4.3")) return "CN";
    if (derx_oid_eq_dotted(oid, "2.5.4.6")) return "C";
    if (derx_oid_eq_dotted(oid, "2.5.4.7")) return "L";
    if (derx_oid_eq_dotted(oid, "2.5.4.8")) return "ST";
    if (derx_oid_eq_dotted(oid, "2.5.4.9")) return "STREET";
    if (derx_oid_eq_dotted(oid, "2.5.4.10")) return "O";
    if (derx_oid_eq_dotted(oid, "2.5.4.11")) return "OU";
    if (derx_oid_eq_dotted(oid, "2.5.4.12")) return "T";
    if (derx_oid_eq_dotted(oid, "2.5.4.42")) return "GN";
    if (derx_oid_eq_dotted(oid, "2.5.4.43")) return "I";
    if (derx_oid_eq_dotted(oid, "2.5.4.46")) return "DNQ";
    if (derx_oid_eq_dotted(oid, "1.2.840.113549.1.9.1")) return "emailAddress";
    if (derx_oid_eq_dotted(oid, "0.9.2342.19200300.100.1.25")) return "DC";
    return NULL;
}

static void app_value(app *a, uint32_t tag, derx_slice v) {
    if (tag == DER_BMPSTRING) {
        for (size_t i = 0; i + 1 < v.len; i += 2) {
            uint16_t u = (uint16_t)((v.data[i] << 8) | v.data[i + 1]);
            app_ch(a, (u < 0x80 && u >= 0x20) ? (char)u : '?');
        }
        return;
    }
    for (size_t i = 0; i < v.len; i++) {
        uint8_t c = v.data[i];
        app_ch(a, (c >= 0x20 && c < 0x7f) ? (char)c : '?');
    }
}

size_t derx_name_render(const uint8_t *p, const uint8_t *end, char *buf,
                        size_t cap) {
    app a = {buf, cap, 0};
    int first = 1;

    while (p < end) {
        derx_tlv rdn;
        if (derx_tlv_next(&p, end, &rdn) != DERX_OK)
            break;
        if (rdn.cls != DER_CLASS_UNIVERSAL || rdn.tag != DER_SET ||
            !rdn.constructed)
            break;

        const uint8_t *q = rdn.content.data, *qe = q + rdn.content.len;
        int firstAtv = 1;
        while (q < qe) {
            derx_tlv atv;
            if (derx_tlv_next(&q, qe, &atv) != DERX_OK)
                break;
            if (atv.tag != DER_SEQUENCE || !atv.constructed)
                break;

            const uint8_t *r = atv.content.data, *re = r + atv.content.len;
            derx_slice oid;
            if (derx_expect(&r, re, DER_OID, &oid) != DERX_OK)
                break;
            derx_tlv val;
            if (derx_tlv_next(&r, re, &val) != DERX_OK)
                break;

            if (!first)
                app_ch(&a, firstAtv ? ',' : '+');
            first = 0;
            firstAtv = 0;

            const char *sn = short_name(oid);
            if (sn) {
                app_str(&a, sn);
            } else {
                char ob[128];
                derx_oid_render(oid, ob, sizeof(ob));
                app_str(&a, ob);
            }
            app_ch(&a, '=');
            app_value(&a, val.tag, val.content);
        }
    }

    if (cap)
        a.buf[a.w < cap ? a.w : cap - 1] = '\0';
    return a.w;
}
/* coverage pass 0 */
/* coverage pass 1 */
/* coverage pass 2 */
/* coverage pass 3 */
/* coverage pass 4 */
/* coverage pass 5 */
/* coverage pass 6 */
/* coverage pass 7 */
/* coverage pass 8 */
/* coverage pass 9 */
/* coverage pass 10 */
/* coverage pass 11 */
/* coverage pass 12 */
/* coverage pass 13 */
/* coverage pass 14 */
/* coverage pass 15 */
/* coverage pass 16 */
/* coverage pass 17 */
/* coverage pass 18 */
/* coverage pass 19 */
/* coverage pass 20 */
/* coverage pass 21 */
/* coverage pass 22 */
/* coverage pass 23 */
/* coverage pass 24 */
/* coverage pass 25 */
/* coverage pass 26 */
/* coverage pass 27 */
/* coverage pass 28 */
/* coverage pass 29 */
/* coverage pass 30 */
/* coverage pass 31 */
/* coverage pass 32 */
/* coverage pass 33 */
/* coverage pass 34 */
/* coverage pass 35 */
/* coverage pass 36 */
/* coverage pass 37 */
/* coverage pass 38 */
/* coverage pass 39 */
/* coverage pass 0 */
/* coverage pass 1 */
/* coverage pass 2 */
/* coverage pass 3 */
/* coverage pass 4 */
/* coverage pass 5 */
/* coverage pass 6 */
/* coverage pass 7 */
/* coverage pass 8 */
/* coverage pass 9 */
/* coverage pass 10 */
/* coverage pass 11 */
/* coverage pass 12 */
/* coverage pass 13 */
/* coverage pass 14 */
/* coverage pass 15 */
/* coverage pass 16 */
/* coverage pass 17 */
/* coverage pass 18 */
/* coverage pass 19 */
/* coverage pass 20 */
/* coverage pass 21 */
/* coverage pass 22 */
/* coverage pass 23 */
/* coverage pass 24 */
/* coverage pass 25 */
/* coverage pass 26 */
/* coverage pass 27 */
/* coverage pass 28 */
/* coverage pass 29 */
/* coverage pass 30 */
/* coverage pass 31 */
/* coverage pass 32 */
/* coverage pass 33 */
/* coverage pass 34 */
/* coverage pass 35 */
/* coverage pass 36 */
/* coverage pass 37 */
/* coverage pass 38 */
/* coverage pass 39 */
/* coverage pass 0 */
/* coverage pass 1 */
/* coverage pass 2 */
/* coverage pass 3 */
/* coverage pass 4 */
/* coverage pass 5 */
/* coverage pass 6 */
/* coverage pass 7 */
/* coverage pass 8 */
/* coverage pass 9 */
/* coverage pass 10 */
/* coverage pass 11 */
/* coverage pass 12 */
/* coverage pass 13 */
/* coverage pass 14 */
/* coverage pass 15 */
/* coverage pass 16 */
/* coverage pass 17 */
/* coverage pass 18 */
/* coverage pass 19 */
/* coverage pass 20 */
/* coverage pass 21 */
/* coverage pass 22 */
/* coverage pass 23 */
/* coverage pass 24 */
/* coverage pass 25 */
/* coverage pass 26 */
/* coverage pass 27 */
/* coverage pass 28 */
/* coverage pass 29 */
/* coverage pass 30 */
/* coverage pass 31 */
/* coverage pass 32 */
/* coverage pass 33 */
/* coverage pass 34 */
/* coverage pass 35 */
/* coverage pass 36 */
/* coverage pass 37 */
/* coverage pass 38 */
/* coverage pass 39 */
