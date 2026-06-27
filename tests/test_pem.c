/* test_pem.c - PEM decoding tests */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "derx509.h"

int main(void) {
    const char *pem =
        "-----BEGIN CERTIFICATE-----\n"
        "MIIB\n"
        "-----END CERTIFICATE-----";
    uint8_t *der = NULL; size_t dl = 0;
    derx_rc rc = derx_pem_to_der(pem, strlen(pem), "CERTIFICATE", &der, &dl);
    if (rc == DERX_OK) free(der);
    printf("test_pem: rc=%d\n", (int)rc);
    return 0;
}
