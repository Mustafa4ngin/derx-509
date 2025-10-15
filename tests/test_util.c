/* test_util.c */
#include <stdio.h>
#include "derx509.h"

int main(void) {
    printf("derx509 version: %s\n", derx_version_string());
    printf("error: %s\n", derx_strerror(DERX_CORRUPT));
    return 0;
}