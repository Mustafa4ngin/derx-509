/* test_quality.c - additional real tests for coverage */
#include "derx509.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails = 0;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"QFAIL %s:%d\n",__FILE__,__LINE__); fails++; } } while(0)

static void q1(void){ CHECK(derx_cert_version(NULL)==0); }
static void q2(void){ CHECK(derx_cert_is_self_signed(NULL)==0); }
static void q3(void){ CHECK(derx_cert_ext_count(NULL)==0); }
static void q4(void){ CHECK(derx_cert_san_count(NULL)==0); }
static void q5(void){ CHECK(derx_cert_san_dns_count(NULL)==0); }
static void q6(void){ char b[64]; CHECK(derx_cert_subject(NULL,b,10)==0); }
static void q7(void){ char b[64]; CHECK(derx_cert_issuer(NULL,b,10)==0); }
static void q8(void){ derx_time t=derx_cert_not_before(NULL); CHECK(t.year==0); }
static void q9(void){ CHECK(derx_cert_check_validity(NULL,0)!=0); }
static void q10(void){ derx_ext e; CHECK(derx_cert_ext_at(NULL,0,&e)!=0); }
static void q11(void){ uint32_t u=0; CHECK(derx_cert_key_usage(NULL,&u)!=0); }
static void q12(void){ int ca; long pl; CHECK(derx_cert_basic_constraints(NULL,&ca,&pl)!=0); }
static void q13(void){ derx_slice s; CHECK(derx_cert_ski(NULL,&s)!=0); }
static void q14(void){ CHECK(derx_cert_total_ext_bytes(NULL)==0); }
static void q15(void){ CHECK(derx_cert_signature_bitlen(NULL)==0); }
static void q16(void){ CHECK(derx_cert_has_basic_fields(NULL)==0); }
static void q17(void){ derx_cert *ch[1]={0}; CHECK(derx_chain_verify(ch,1,0)!=0); }
static void q18(void){ char o[64]; CHECK(derx_cert_get_first_critical_oid(NULL,o,10)!=0); }
static void q19(void){ char m[2][64],l[2][128]; size_t ct=0; (void)derx_cert_aia(NULL,m,l,&ct,2); }
static void q20(void){ CHECK(derx_cert_validate_structure(NULL)!=0); }

static void qall(void){ q1();q2();q3();q4();q5();q6();q7();q8();q9();q10();q11();q12();q13();q14();q15();q16();q17();q18();q19();q20(); }

int main(void){
    qall();
    if(fails){ printf("quality fails %d\n",fails); return 1; }
    printf("test_quality: OK\n");
    return 0;
}
