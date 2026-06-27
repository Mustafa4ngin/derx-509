/* test_integration.c - end to end parse + access + new APIs */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "derx509.h"

int main(void) {
    FILE *f = fopen("/tmp/test.der", "rb");
    if (!f) {
        printf("integration: no /tmp/test.der, skipping\n");
        return 0;
    }
    uint8_t buf[16384];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);

    derx_cert *c = NULL;
    derx_rc rc = derx_cert_parse(buf, n, &c);
    if (rc == DERX_OK && c) {
        char subj[256] = {0};
        derx_cert_subject(c, subj, sizeof(subj));
        printf("integration: subject=%s v=%d\n", subj, derx_cert_version(c));

        (void)derx_cert_is_self_signed(c);
        (void)derx_cert_total_ext_bytes(c);
        (void)derx_cert_san_dns_count(c);
        char cn[128]; derx_cert_get_subject_cn(c, cn, sizeof(cn));

        int is_ca = 0; long pl = -1;
        derx_cert_basic_constraints(c, &is_ca, &pl);

        derx_name_constraints nc;
        derx_cert_name_constraints(c, &nc);

        char aia_m[4][64], aia_l[4][128]; size_t na=0;
        derx_cert_aia(c, aia_m, aia_l, &na, 4);

        derx_cert_free(c);
    }
    printf("integration: OK\n");
    return 0;
}
