/*
 * derx509 internals shared across translation units. Not part of the ABI.
 */
#ifndef DERX509_INTERNAL_H
#define DERX509_INTERNAL_H

#include "derx509.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* DER constants                                                      */
/* ------------------------------------------------------------------ */

enum {
    DER_CLASS_UNIVERSAL = 0,
    DER_CLASS_APPLICATION = 1,
    DER_CLASS_CONTEXT = 2,
    DER_CLASS_PRIVATE = 3
};

/* universal tag numbers */
enum {
    DER_BOOLEAN = 0x01,
    DER_INTEGER = 0x02,
    DER_BIT_STRING = 0x03,
    DER_OCTET_STRING = 0x04,
    DER_NULL = 0x05,
    DER_OID = 0x06,
    DER_UTF8STRING = 0x0C,
    DER_SEQUENCE = 0x10,
    DER_SET = 0x11,
    DER_PRINTABLESTRING = 0x13,
    DER_T61STRING = 0x14,
    DER_IA5STRING = 0x16,
    DER_UTCTIME = 0x17,
    DER_GENERALIZEDTIME = 0x18,
    DER_BMPSTRING = 0x1E
};

#define DER_MAX_DEPTH 64
#define DERX_MAX_EXTS 64

/* ------------------------------------------------------------------ */
/* der.c — TLV decoder (the fuzz core)                                */
/* ------------------------------------------------------------------ */

typedef struct derx_tlv {
    uint8_t cls;        /* DER_CLASS_*                       */
    bool constructed;
    uint32_t tag;       /* tag number                        */
    derx_slice content; /* value bytes, zero-copy into input */
    size_t hdr_len;     /* number of tag+length bytes        */
} derx_tlv;

/* Parse exactly one TLV beginning at *p (within [*p,end)). On success fills
 * `out` and advances *p past the whole TLV. */
derx_rc derx_tlv_next(const uint8_t **p, const uint8_t *end, derx_tlv *out);

/* Require the next TLV to be a UNIVERSAL value of `tag`; return its content. */
derx_rc derx_expect(const uint8_t **p, const uint8_t *end, uint32_t tag,
                    derx_slice *content);

/* Like derx_expect but hands back a [inner,inner_end) window over the content
 * (for constructed values you want to descend into). */
derx_rc derx_into(const uint8_t **p, const uint8_t *end, uint32_t tag,
                  const uint8_t **inner, const uint8_t **inner_end);

/* Typed readers over a value's content bytes. */
derx_rc derx_read_bool(derx_slice content, bool *out);
derx_rc derx_read_uint(derx_slice content, uint64_t *out);
derx_rc derx_skip(const uint8_t **p, const uint8_t *end);
derx_rc derx_read_integer_raw(derx_slice content, derx_slice *out);
size_t derx_read_string(derx_slice content, uint32_t tag, char *buf, size_t cap);
derx_rc derx_validate_tree(const uint8_t *p, const uint8_t *end, int depth);
derx_rc derx_optional_context(const uint8_t **p, const uint8_t *end, uint32_t tag, derx_slice *out);

/* ------------------------------------------------------------------ */
/* oid.c / time.c / bignum.c / name.c                                 */
/* ------------------------------------------------------------------ */

size_t derx_oid_render(derx_slice oid, char *buf, size_t cap);
int derx_oid_eq_dotted(derx_slice oid, const char *dotted);

derx_rc derx_time_parse(uint32_t tag, derx_slice s, derx_time *out);

size_t derx_int_hex(derx_slice integer, char *buf, size_t cap);
int derx_int_cmp(derx_slice a, derx_slice b);

/* Render an RDNSequence (window [p,end)) RFC4514-style. Returns needed length. */
size_t derx_name_render(const uint8_t *p, const uint8_t *end, char *buf,
                        size_t cap);
size_t derx_name_count_rdns(const uint8_t *p, const uint8_t *end);
derx_rc derx_name_get_first_cn(const uint8_t *p, const uint8_t *end, char *buf, size_t cap);

/* ------------------------------------------------------------------ */
/* ext.c                                                              */
/* ------------------------------------------------------------------ */

/* Parse the extensions SEQUENCE content into c->exts[]. */
derx_rc derx_parse_extensions(derx_cert *c, derx_slice seq);

/* ------------------------------------------------------------------ */
/* util.c                                                            */
/* ------------------------------------------------------------------ */

void *derx_xmemdup(const void *p, size_t n);
size_t derx_hex(const uint8_t *in, size_t n, char *buf, size_t cap);

/* ------------------------------------------------------------------ */
/* parsed certificate (owned by derx_cert)                            */
/* ------------------------------------------------------------------ */

struct derx_cert {
    uint8_t *buf; /* owned copy of the DER input        */
    size_t buf_len;

    int version; /* 1, 2 or 3                           */
    derx_slice serial;
    derx_slice tbs;       /* raw TBSCertificate (with header)   */
    derx_slice sig_alg;   /* outer signatureAlgorithm OID       */
    derx_slice signature; /* signatureValue (BIT STRING bits)   */

    derx_slice issuer;  /* RDNSequence content window          */
    derx_slice subject; /* RDNSequence content window          */
    derx_time not_before, not_after;

    derx_slice spki_alg;  /* SPKI algorithm OID                 */
    derx_slice spki_bits; /* SPKI subjectPublicKey bits         */

    derx_ext exts[DERX_MAX_EXTS];
    size_t n_exts;
};

#endif /* DERX509_INTERNAL_H */
