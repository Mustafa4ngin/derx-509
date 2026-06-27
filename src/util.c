/*
 * Small shared helpers: diagnostics, hex rendering, and a checked memory dup.
 */
#include "internal.h"

#include <stdlib.h>

const char *derx_strerror(derx_rc rc) {
    switch (rc) {
    case DERX_OK:          return "ok";
    case DERX_CORRUPT:     return "malformed encoding";
    case DERX_NOMEM:       return "out of memory";
    case DERX_INVAL:       return "invalid argument";
    case DERX_UNSUPPORTED: return "unsupported feature";
    case DERX_NOTFOUND:    return "not found";
    case DERX_VERIFY:      return "verification failed";
    }
    return "unknown error";
}


void *derx_xmemdup(const void *p, size_t n) {
    void *q = malloc(n ? n : 1);
    if (q && n)
        memcpy(q, p, n);
    return q;
}

/* Lowercase hex of `in` into `buf`; returns the full length needed (excluding
 * the NUL), even if it would exceed `cap`. */
size_t derx_hex(const uint8_t *in, size_t n, char *buf, size_t cap) {
    static const char H[] = "0123456789abcdef";
    size_t need = n * 2;
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        if (w + 2 < cap) {
            buf[w] = H[in[i] >> 4];
            buf[w + 1] = H[in[i] & 0x0f];
        }
        w += 2;
    }
    if (cap)
        buf[w < cap ? w : cap - 1] = '\0';
    return need;
}

const char *derx_version_string(void) {
    return "derx509 0.1.0";
}





