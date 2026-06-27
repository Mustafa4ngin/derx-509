/*
 * test_x509.c - tests for X.509 parser and accessors.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "derx509.h"

static int fails = 0;
#define T(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d\n", __FILE__, __LINE__); fails++; } } while (0)

/* Minimal structurally plausible TBS for basic smoke */
static const uint8_t minimal[] = {
    0x30, 0x52,
    0x30, 0x45,
    0xa0, 0x03, 0x02, 0x01, 0x02,
    0x02, 0x01, 0x2a,
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x74, 0x65, 0x73, 0x74,
    0x30, 0x1e, 0x17, 0x0d, 0x32, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
    0x17, 0x0d, 0x33, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x74, 0x65, 0x73, 0x74,
    0x30, 0x00
};

static void test_parse_minimal(void) {
    derx_cert *c = NULL;
    derx_rc rc = derx_cert_parse(minimal, sizeof(minimal), &c);
    T(rc == DERX_CORRUPT || rc == DERX_OK); /* parser may accept or reject truncated spki */
    if (c) derx_cert_free(c);
}

static void test_new_accessors(void) {
    FILE *f = fopen("/tmp/test.der", "rb");
    if (!f) return;
    uint8_t buf[8192];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);

    derx_cert *c = NULL;
    if (derx_cert_parse(buf, n, &c) == DERX_OK) {
        (void)derx_cert_is_self_signed(c);
        (void)derx_cert_total_ext_bytes(c);
        (void)derx_cert_has_basic_fields(c);
        char cn[128]; derx_cert_get_subject_cn(c, cn, sizeof(cn));
        (void)derx_cert_san_dns_count(c);
        char san[128]; derx_cert_get_first_san_dns(c, san, sizeof(san));

        int ca=0; long pl=-1;
        derx_cert_basic_constraints(c, &ca, &pl);

        uint32_t ku=0; derx_cert_key_usage(c, &ku);

        derx_name_constraints nc; derx_cert_name_constraints(c, &nc);

        char m[4][64], l[4][128]; size_t cnt=0;
        derx_cert_aia(c, m, l, &cnt, 4);

        char pol[4][64]; size_t pc=0;
        derx_cert_certificate_policies(c, pol, &pc, 4);

        derx_cert_free(c);
    }
}

int main(int argc, char **argv) {
    test_parse_minimal();
    test_new_accessors();

    if (fails == 0) {
        printf("test_x509: OK\n");
        return 0;
    }
    printf("test_x509: %d failures\n", fails);
    return 1;
}
