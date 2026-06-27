/*
 * PEM envelope decode: find the first "-----BEGIN ...-----" block (optionally
 * matching a label), base64-decode its body up to "-----END", and hand back a
 * freshly allocated DER buffer.
 */
#include "internal.h"

#include <stdlib.h>

static const uint8_t *find(const uint8_t *hay, size_t hn, const char *needle) {
    size_t nn = strlen(needle);
    if (nn == 0 || nn > hn)
        return NULL;
    for (size_t i = 0; i + nn <= hn; i++)
        if (memcmp(hay + i, needle, nn) == 0)
            return hay + i;
    return NULL;
}

static int b64val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

derx_rc derx_pem_to_der(const char *pem, size_t len, const char *label,
                        uint8_t **der, size_t *der_len) {
    const uint8_t *p = (const uint8_t *)pem;
    const uint8_t *begin = find(p, len, "-----BEGIN");
    if (!begin)
        return DERX_NOTFOUND;
    const uint8_t *end_of_in = p + len;

    if (label && *label) {
        const uint8_t *lab = find(begin, (size_t)(end_of_in - begin), label);
        const uint8_t *eol0 = find(begin, (size_t)(end_of_in - begin), "\n");
        if (!lab || (eol0 && lab > eol0))
            return DERX_NOTFOUND; /* label not on the BEGIN line */
    }

    /* body starts after the BEGIN line */
    const uint8_t *nl = begin;
    while (nl < end_of_in && *nl != '\n')
        nl++;
    if (nl >= end_of_in)
        return DERX_CORRUPT;
    const uint8_t *body = nl + 1;

    const uint8_t *endmark = find(body, (size_t)(end_of_in - body), "-----END");
    if (!endmark)
        return DERX_CORRUPT;

    size_t blen = (size_t)(endmark - body);
    uint8_t *out = malloc(blen / 4 * 3 + 4);
    if (!out)
        return DERX_NOMEM;

    int quad[4], qn = 0;
    size_t w = 0;
    for (const uint8_t *q = body; q < endmark; q++) {
        if (*q == '-')
            break;
        int v = b64val(*q);
        if (v < 0)
            continue; /* skip whitespace/newlines */
        quad[qn++] = v;
        if (qn == 4) {
            out[w++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
            out[w++] = (uint8_t)((quad[1] << 4) | (quad[2] >> 2));
            out[w++] = (uint8_t)((quad[2] << 6) | quad[3]);
            qn = 0;
        }
    }
    /* trailing group with '=' padding */
    if (qn == 2) {
        out[w++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
    } else if (qn == 3) {
        out[w++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
        out[w++] = (uint8_t)((quad[1] << 4) | (quad[2] >> 2));
    } else if (qn != 0) {
        free(out);
        return DERX_CORRUPT;
    }

    if (w == 0) {
        free(out);
        return DERX_CORRUPT;
    }
    *der = out;
    *der_len = w;
    return DERX_OK;
}
