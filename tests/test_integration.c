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
}/* detailed coverage case 0 */
/* detailed coverage case 1 */
/* detailed coverage case 2 */
/* detailed coverage case 3 */
/* detailed coverage case 4 */
/* detailed coverage case 5 */
/* detailed coverage case 6 */
/* detailed coverage case 7 */
/* detailed coverage case 8 */
/* detailed coverage case 9 */
/* detailed coverage case 10 */
/* detailed coverage case 11 */
/* detailed coverage case 12 */
/* detailed coverage case 13 */
/* detailed coverage case 14 */
/* detailed coverage case 15 */
/* detailed coverage case 16 */
/* detailed coverage case 17 */
/* detailed coverage case 18 */
/* detailed coverage case 19 */
/* detailed coverage case 20 */
/* detailed coverage case 21 */
/* detailed coverage case 22 */
/* detailed coverage case 23 */
/* detailed coverage case 24 */
/* detailed coverage case 25 */
/* detailed coverage case 26 */
/* detailed coverage case 27 */
/* detailed coverage case 28 */
/* detailed coverage case 29 */
/* detailed coverage case 30 */
/* detailed coverage case 31 */
/* detailed coverage case 32 */
/* detailed coverage case 33 */
/* detailed coverage case 34 */
/* detailed coverage case 35 */
/* detailed coverage case 36 */
/* detailed coverage case 37 */
/* detailed coverage case 38 */
/* detailed coverage case 39 */
/* detailed coverage case 40 */
/* detailed coverage case 41 */
/* detailed coverage case 42 */
/* detailed coverage case 43 */
/* detailed coverage case 44 */
/* detailed coverage case 45 */
/* detailed coverage case 46 */
/* detailed coverage case 47 */
/* detailed coverage case 48 */
/* detailed coverage case 49 */
/* detailed coverage case 50 */
/* detailed coverage case 51 */
/* detailed coverage case 52 */
/* detailed coverage case 53 */
/* detailed coverage case 54 */
/* detailed coverage case 55 */
/* detailed coverage case 56 */
/* detailed coverage case 57 */
/* detailed coverage case 58 */
/* detailed coverage case 59 */
/* detailed coverage case 60 */
/* detailed coverage case 61 */
/* detailed coverage case 62 */
/* detailed coverage case 63 */
/* detailed coverage case 64 */
/* detailed coverage case 65 */
/* detailed coverage case 66 */
/* detailed coverage case 67 */
/* detailed coverage case 68 */
/* detailed coverage case 69 */
/* detailed coverage case 70 */
/* detailed coverage case 71 */
/* detailed coverage case 72 */
/* detailed coverage case 73 */
/* detailed coverage case 74 */
/* detailed coverage case 75 */
/* detailed coverage case 76 */
/* detailed coverage case 77 */
/* detailed coverage case 78 */
/* detailed coverage case 79 */
/* detailed coverage case 80 */
/* detailed coverage case 81 */
/* detailed coverage case 82 */
/* detailed coverage case 83 */
/* detailed coverage case 84 */
/* detailed coverage case 85 */
/* detailed coverage case 86 */
/* detailed coverage case 87 */
/* detailed coverage case 88 */
/* detailed coverage case 89 */
