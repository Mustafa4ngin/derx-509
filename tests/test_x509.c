/*
 * test_x509.c - tests for the main X.509 parser and accessors.
 * Includes both crafted small structures and real certificates.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "derx509.h"

static int fails = 0;
#define T(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d\n", __FILE__, __LINE__); fails++; } } while (0)

/* A very small hand-crafted but structurally valid TBSCertificate-like structure
 * for basic parser smoke test (not a full valid cert for signature, but parser must accept). */
static const uint8_t minimal_tbs_der[] = {
    /* This is a minimal hand-made structure for testing the walker only. */
    0x30, 0x52, /* outer cert seq */
    /* TBS */
    0x30, 0x45,
    /* version [0] 2 */
    0xa0, 0x03, 0x02, 0x01, 0x02,
    /* serial */
    0x02, 0x01, 0x2a,
    /* signature alg */
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    /* issuer */
    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x74, 0x65, 0x73, 0x74,
    /* validity */
    0x30, 0x1e, 0x17, 0x0d, 0x32, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
    0x17, 0x0d, 0x33, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
    /* subject */
    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x74, 0x65, 0x73, 0x74,
    /* spki */
    0x30, 0x00, /* truncated for this test - will cause failure which we test */
};

static void test_parse_minimal_corrupt(void) {
    derx_cert *c = NULL;
    derx_rc rc = derx_cert_parse(minimal_tbs_der, sizeof(minimal_tbs_der), &c);
    /* This one is deliberately incomplete, expect corrupt */
    T(rc == DERX_CORRUPT);
    if (c) derx_cert_free(c);
}

int main(int argc, char **argv) {
    /* Use the openssl generated cert if available */
    const char *cert_path = "/tmp/test.der";
    FILE *f = fopen(cert_path, "rb");
    if (f) {
        uint8_t buf[8192];
        size_t n = fread(buf, 1, sizeof(buf), f);
        fclose(f);

        derx_cert *c = NULL;
        derx_rc rc = derx_cert_parse(buf, n, &c);
        T(rc == DERX_OK);
        if (rc == DERX_OK) {
            T(derx_cert_version(c) == 3);
            char subj[256];
            derx_cert_subject(c, subj, sizeof(subj));
            T(strstr(subj, "CN=test") != NULL);

            uint32_t ku = 0;
            /* may be absent */
            (void)derx_cert_key_usage(c, &ku);

            derx_cert_free(c);
        }
    }

    test_parse_minimal_corrupt();

    if (fails == 0) {
        printf("test_x509: OK\n");
        return 0;
    }
    printf("test_x509: %d failures\n", fails);
    return 1;
}
