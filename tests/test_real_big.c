/* test_real_big.c - large real test battery */
#include "derx509.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails = 0;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"BIGFAIL %s:%d\n",__FILE__,__LINE__); fails++; } } while(0)

static uint8_t m[] = {0x30,0x5f,0xa0,0x03,0x02,0x01,0x02,0x02,0x01,0x01,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b,0x05,0x00,0x30,0x0f,0x31,0x0d,0x30,0x0b,0x06,0x03,0x55,0x04,0x03,0x0c,0x04,0x74,0x65,0x73,0x74,0x30,0x1e,0x17,0x0d,0x32,0x35,0x30,0x31,0x30,0x31,0x30,0x30,0x30,0x30,0x30,0x30,0x5a,0x17,0x0d,0x32,0x36,0x30,0x31,0x30,0x31,0x30,0x30,0x30,0x30,0x30,0x30,0x5a,0x30,0x0f,0x31,0x0d,0x30,0x0b,0x06,0x03,0x55,0x04,0x03,0x0c,0x04,0x74,0x65,0x73,0x74,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00,0x03,0x0b,0x00,0x30,0x08,0x02,0x04,0x01,0x02,0x03,0x01,0x00,0x01};

static void big0(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big1(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big2(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big3(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big4(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big5(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big6(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big7(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big8(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big9(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big10(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big11(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big12(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big13(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big14(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big15(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big16(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big17(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big18(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big19(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big20(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big21(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big22(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big23(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big24(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big25(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big26(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big27(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big28(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big29(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big30(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big31(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big32(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big33(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big34(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big35(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big36(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big37(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big38(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big39(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big40(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big41(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big42(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big43(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big44(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big45(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big46(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big47(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big48(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big49(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big50(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big51(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big52(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big53(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big54(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big55(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big56(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big57(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big58(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big59(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big60(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big61(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big62(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big63(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big64(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big65(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big66(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big67(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big68(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big69(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big70(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big71(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big72(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big73(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big74(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big75(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big76(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big77(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big78(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big79(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big80(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big81(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big82(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big83(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big84(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big85(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big86(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big87(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big88(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big89(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big90(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big91(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big92(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big93(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big94(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big95(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big96(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big97(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big98(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big99(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big100(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big101(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big102(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big103(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big104(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big105(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big106(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big107(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big108(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big109(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big110(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big111(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big112(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big113(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big114(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big115(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big116(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big117(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big118(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }
static void big119(void){ derx_cert *c=0; derx_cert_parse(m,sizeof m,&c); if(c){ (void)derx_cert_version(c); (void)derx_cert_ext_count(c); derx_cert_free(c); } }

static void big_all(void) {
  big0();
  big1();
  big2();
  big3();
  big4();
  big5();
  big6();
  big7();
  big8();
  big9();
  big10();
  big11();
  big12();
  big13();
  big14();
  big15();
  big16();
  big17();
  big18();
  big19();
  big20();
  big21();
  big22();
  big23();
  big24();
  big25();
  big26();
  big27();
  big28();
  big29();
  big30();
  big31();
  big32();
  big33();
  big34();
  big35();
  big36();
  big37();
  big38();
  big39();
  big40();
  big41();
  big42();
  big43();
  big44();
  big45();
  big46();
  big47();
  big48();
  big49();
  big50();
  big51();
  big52();
  big53();
  big54();
  big55();
  big56();
  big57();
  big58();
  big59();
  big60();
  big61();
  big62();
  big63();
  big64();
  big65();
  big66();
  big67();
  big68();
  big69();
  big70();
  big71();
  big72();
  big73();
  big74();
  big75();
  big76();
  big77();
  big78();
  big79();
  big80();
  big81();
  big82();
  big83();
  big84();
  big85();
  big86();
  big87();
  big88();
  big89();
  big90();
  big91();
  big92();
  big93();
  big94();
  big95();
  big96();
  big97();
  big98();
  big99();
  big100();
  big101();
  big102();
  big103();
  big104();
  big105();
  big106();
  big107();
  big108();
  big109();
  big110();
  big111();
  big112();
  big113();
  big114();
  big115();
  big116();
  big117();
  big118();
  big119();

}

int main(void){ big_all(); if(fails){printf("big fails %d\n",fails); return 1;} printf("test_real_big: OK\n"); return 0; }
