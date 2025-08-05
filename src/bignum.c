/*
 * Minimal big-integer handling for certificate serial numbers, which are
 * arbitrary-length INTEGERs. We don't do arithmetic — just leading-zero
 * normalization, hex rendering, and magnitude comparison.
 */
#include "internal.h"

/* strip a single DER sign-padding leading zero */
static void strip(derx_slice *s) {
    while (s->len > 1 && s->data[0] == 0x00) {
        s->data++;
        s->len--;
    }
}

size_t derx_int_hex(derx_slice integer, char *buf, size_t cap) {
    derx_slice s = integer;
    strip(&s);
    if (s.len == 0) {
        if (cap)
            buf[0] = '\0';
        return 0;
    }
    return derx_hex(s.data, s.len, buf, cap);
}

int derx_int_cmp(derx_slice a, derx_slice b) {
    strip(&a);
    strip(&b);
    if (a.len != b.len)
        return a.len < b.len ? -1 : 1;
    int c = a.len ? memcmp(a.data, b.data, a.len) : 0;
    return c < 0 ? -1 : c > 0 ? 1 : 0;
}

size_t derx_serial_hex(derx_slice integer, char *buf, size_t cap) {
    return derx_int_hex(integer, buf, cap);
}
