#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "derx509.h"
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    derx_cert *c = NULL;
    if (derx_cert_parse(Data, Size, &c) == DERX_OK && c) {
        (void)derx_cert_version(c); (void)derx_cert_serial(c);
        char b[256]; (void)derx_cert_subject(c,b,sizeof(b)); (void)derx_cert_issuer(c,b,sizeof(b));
        int ca=0; long pl=-1; (void)derx_cert_basic_constraints(c,&ca,&pl);
        uint32_t ku=0; (void)derx_cert_key_usage(c,&ku);
        char s[4][128]={{0}}; (void)derx_cert_get_san_dns(c,s,4);
        derx_cert_free(c);
    }
    derx_cert *c2=NULL; (void)derx_cert_parse_pem((const char*)Data,Size,&c2); if(c2)derx_cert_free(c2);
    return 0;
}
