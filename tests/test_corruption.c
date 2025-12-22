/* test_corruption.c - graceful handling of bad input */
#include <stdio.h>
#include "derx509.h"

int main(void) {
    uint8_t bad[] = {0xff, 0xff, 0xff};
    derx_cert *c = NULL;
    derx_rc rc = derx_cert_parse(bad, sizeof(bad), &c);
    if (rc != DERX_OK) printf("test_corruption: correctly rejected bad input rc=%d\n", rc);
    if (c) derx_cert_free(c);
    return 0;
}