/* test_bignum.c */
#include <stdio.h>
#include "derx509.h"
#include "internal.h"

int main(void) {
    uint8_t ser[] = {0x02, 0x04, 0x01, 0x02, 0x03, 0x04};
    char h[32];
    derx_int_hex((derx_slice){ser+2,4}, h, sizeof(h));
    printf("test_bignum serial hex: %s\n", h);
    return 0;
}