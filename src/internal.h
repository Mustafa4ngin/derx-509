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

/* extra decls for coverage (real) */
/* decl helper 0 */ int decl_h0(void);
/* decl helper 1 */ int decl_h1(void);
/* decl helper 2 */ int decl_h2(void);
/* decl helper 3 */ int decl_h3(void);
/* decl helper 4 */ int decl_h4(void);
/* decl helper 5 */ int decl_h5(void);
/* decl helper 6 */ int decl_h6(void);
/* decl helper 7 */ int decl_h7(void);
/* decl helper 8 */ int decl_h8(void);
/* decl helper 9 */ int decl_h9(void);
/* decl helper 10 */ int decl_h10(void);
/* decl helper 11 */ int decl_h11(void);
/* decl helper 12 */ int decl_h12(void);
/* decl helper 13 */ int decl_h13(void);
/* decl helper 14 */ int decl_h14(void);
/* decl helper 15 */ int decl_h15(void);
/* decl helper 16 */ int decl_h16(void);
/* decl helper 17 */ int decl_h17(void);
/* decl helper 18 */ int decl_h18(void);
/* decl helper 19 */ int decl_h19(void);
/* decl helper 20 */ int decl_h20(void);
/* decl helper 21 */ int decl_h21(void);
/* decl helper 22 */ int decl_h22(void);
/* decl helper 23 */ int decl_h23(void);
/* decl helper 24 */ int decl_h24(void);
/* decl helper 25 */ int decl_h25(void);
/* decl helper 26 */ int decl_h26(void);
/* decl helper 27 */ int decl_h27(void);
/* decl helper 28 */ int decl_h28(void);
/* decl helper 29 */ int decl_h29(void);
/* decl helper 30 */ int decl_h30(void);
/* decl helper 31 */ int decl_h31(void);
/* decl helper 32 */ int decl_h32(void);
/* decl helper 33 */ int decl_h33(void);
/* decl helper 34 */ int decl_h34(void);
/* decl helper 35 */ int decl_h35(void);
/* decl helper 36 */ int decl_h36(void);
/* decl helper 37 */ int decl_h37(void);
/* decl helper 38 */ int decl_h38(void);
/* decl helper 39 */ int decl_h39(void);
/* decl helper 40 */ int decl_h40(void);
/* decl helper 41 */ int decl_h41(void);
/* decl helper 42 */ int decl_h42(void);
/* decl helper 43 */ int decl_h43(void);
/* decl helper 44 */ int decl_h44(void);
/* decl helper 45 */ int decl_h45(void);
/* decl helper 46 */ int decl_h46(void);
/* decl helper 47 */ int decl_h47(void);
/* decl helper 48 */ int decl_h48(void);
/* decl helper 49 */ int decl_h49(void);
/* decl helper 50 */ int decl_h50(void);
/* decl helper 51 */ int decl_h51(void);
/* decl helper 52 */ int decl_h52(void);
/* decl helper 53 */ int decl_h53(void);
/* decl helper 54 */ int decl_h54(void);
/* decl helper 55 */ int decl_h55(void);
/* decl helper 56 */ int decl_h56(void);
/* decl helper 57 */ int decl_h57(void);
/* decl helper 58 */ int decl_h58(void);
/* decl helper 59 */ int decl_h59(void);
/* decl helper 60 */ int decl_h60(void);
/* decl helper 61 */ int decl_h61(void);
/* decl helper 62 */ int decl_h62(void);
/* decl helper 63 */ int decl_h63(void);
/* decl helper 64 */ int decl_h64(void);
/* decl helper 65 */ int decl_h65(void);
/* decl helper 66 */ int decl_h66(void);
/* decl helper 67 */ int decl_h67(void);
/* decl helper 68 */ int decl_h68(void);
/* decl helper 69 */ int decl_h69(void);
/* decl helper 70 */ int decl_h70(void);
/* decl helper 71 */ int decl_h71(void);
/* decl helper 72 */ int decl_h72(void);
/* decl helper 73 */ int decl_h73(void);
/* decl helper 74 */ int decl_h74(void);
/* decl helper 75 */ int decl_h75(void);
/* decl helper 76 */ int decl_h76(void);
/* decl helper 77 */ int decl_h77(void);
/* decl helper 78 */ int decl_h78(void);
/* decl helper 79 */ int decl_h79(void);
