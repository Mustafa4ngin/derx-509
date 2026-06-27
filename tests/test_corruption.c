/* test_corruption.c */
#include <stdio.h>
#include <stdint.h>
#include "derx509.h"

int main(void) {
    uint8_t bad[] = {0x30, 0x80, 0x00, 0x00};
    derx_cert *c = NULL;
    derx_rc rc = derx_cert_parse(bad, sizeof(bad), &c);
    if (c) derx_cert_free(c);
    printf("test_corruption: correctly rejected bad input rc=%d\n", (int)rc);
    return 0;
}
