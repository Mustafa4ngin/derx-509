/* test_oid.c */
#include <stdio.h>
#include <string.h>
#include "derx509.h"
#include "internal.h"

int main(void) {
    /* 1.2.840.113549.1.1.1 = rsaEncryption */
    uint8_t rsa[] = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
    char buf[64];
    derx_oid_to_string((derx_slice){rsa + 2, sizeof(rsa)-2}, buf, sizeof(buf));
    printf("test_oid: %s\n", buf);
    return 0;
}