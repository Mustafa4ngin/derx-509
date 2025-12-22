/* test_name.c */
#include <stdio.h>
#include "derx509.h"
#include "internal.h"

int main(void) {
    /* minimal RDN */
    uint8_t rdn[] = {0x31,0x0b,0x30,0x09,0x06,0x03,0x55,0x04,0x03,0x0c,0x02,0x43,0x4e};
    char buf[64];
    derx_name_render(rdn, rdn+sizeof(rdn), buf, sizeof(buf));
    printf("test_name: %s\n", buf);
    return 0;
}