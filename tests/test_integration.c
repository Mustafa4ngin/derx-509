/* test_integration.c - end to end parse + access */
#include <stdio.h>
#include <stdlib.h>
#include "derx509.h"

int main(void) {
    /* Load the known good cert from previous generation */
    FILE *f = fopen("/tmp/test.der", "rb");
    if (!f) { printf("no test cert\n"); return 0; }
    uint8_t buf[16384];
    size_t n = fread(buf, 1, sizeof(buf), f); fclose(f);

    derx_cert *c = NULL;
    if (derx_cert_parse(buf, n, &c) == DERX_OK) {
        char subj[256] = {0};
        derx_cert_subject(c, subj, sizeof(subj));
        printf("integration: subject=%s v=%d\n", subj, derx_cert_version(c));
        derx_cert_free(c);
    }
    return 0;
}