#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "derx509.h"
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    uint8_t *d=NULL; size_t dl=0; (void)derx_pem_to_der((const char*)Data,Size,NULL,&d,&dl); if(d) free(d);
    derx_cert *c=NULL; if (derx_cert_parse_pem((const char*)Data,Size,&c)==DERX_OK && c){ (void)derx_cert_version(c); derx_cert_free(c); }
    return 0;
}
