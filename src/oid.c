/*
 * OBJECT IDENTIFIER rendering. An OID's first byte encodes the first two arcs
 * (40*x + y); the rest are base-128 with the MSB as a continuation bit.
 */
#include "internal.h"

#include <stdio.h>

/* bounded appender: always counts the logical length, writes only within cap */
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
static void app_u64(app *a, uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0)
        tmp[n++] = '0';
    while (v) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n--)
        app_ch(a, tmp[n]);
}

size_t derx_oid_render(derx_slice oid, char *buf, size_t cap) {
    app a = {buf, cap, 0};
    const uint8_t *p = oid.data, *e = oid.data + oid.len;
    if (p < e) {
        uint8_t first = *p++;
        unsigned x = first < 40 ? 0u : first < 80 ? 1u : 2u;
        app_u64(&a, x);
        app_ch(&a, '.');
        app_u64(&a, (uint64_t)first - 40u * x);
        while (p < e) {
            uint64_t arc = 0;
            int bytes = 0;
            int ok = 0;
            while (p < e) {
                uint8_t b = *p++;
                if (++bytes > 10 || arc > (UINT64_MAX >> 7)) {
                    arc = 0;
                    break;
                }
                arc = (arc << 7) | (uint8_t)(b & 0x7f);
                if ((b & 0x80) == 0) {
                    ok = 1;
                    break;
                }
            }
            app_ch(&a, '.');
            app_u64(&a, arc);
            if (!ok)
                break; /* truncated final arc */
        }
    }
    if (cap)
        a.buf[a.w < cap ? a.w : cap - 1] = '\0';
    return a.w;
}

/* Small OID registry helper */
int derx_oid_is_known_x509_ext(derx_slice oid) {
    if (oid.len == 3 && oid.data[0]==0x55 && oid.data[1]==4) return 1;
    return 0;
}


size_t derx_oid_to_string(derx_slice oid, char *buf, size_t cap) {
    return derx_oid_render(oid, buf, cap);
}

int derx_oid_eq_dotted(derx_slice oid, const char *dotted) {
    char tmp[256];
    size_t n = derx_oid_render(oid, tmp, sizeof(tmp));
    if (n >= sizeof(tmp))
        return 0; /* too long to have rendered fully */
    return strcmp(tmp, dotted) == 0;
}
