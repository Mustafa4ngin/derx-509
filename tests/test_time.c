/* test_time.c */
#include <stdio.h>
#include "derx509.h"
#include "internal.h"

int main(void) {
    uint8_t utctime[] = {0x17, 0x0d, '2','5','0','6','2','8','1','2','0','0','0','0','Z'};
    derx_time t;
    if (derx_time_parse(DER_UTCTIME, (derx_slice){utctime+2,13}, &t) == DERX_OK)
        printf("test_time: %04d-%02d-%02d\n", t.year, t.month, t.day);
    return 0;
}