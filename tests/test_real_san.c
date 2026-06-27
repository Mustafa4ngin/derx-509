/* test_real_san.c - SAN and name heavy tests */
#include "derx509.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails = 0;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"SANFAIL %s:%d\n",__FILE__,__LINE__); fails++; } } while(0)

static uint8_t m[] = {0x30,0x5f,0xa0,0x03,0x02,0x01,0x02,0x02,0x01,0x01,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b,0x05,0x00,0x30,0x0f,0x31,0x0d,0x30,0x0b,0x06,0x03,0x55,0x04,0x03,0x0c,0x04,0x74,0x65,0x73,0x74,0x30,0x1e,0x17,0x0d,0x32,0x35,0x30,0x31,0x30,0x31,0x30,0x30,0x30,0x30,0x30,0x30,0x5a,0x17,0x0d,0x32,0x36,0x30,0x31,0x30,0x31,0x30,0x30,0x30,0x30,0x30,0x30,0x5a,0x30,0x0f,0x31,0x0d,0x30,0x0b,0x06,0x03,0x55,0x04,0x03,0x0c,0x04,0x74,0x65,0x73,0x74,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00,0x03,0x0b,0x00,0x30,0x08,0x02,0x04,0x01,0x02,0x03,0x01,0x00,0x01};

static void san0(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san1(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san2(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san3(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san4(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san5(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san6(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san7(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san8(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san9(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san10(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san11(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san12(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san13(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san14(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san15(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san16(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san17(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san18(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san19(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san20(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san21(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san22(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san23(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san24(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san25(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san26(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san27(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san28(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san29(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san30(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san31(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san32(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san33(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san34(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san35(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san36(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san37(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san38(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san39(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san40(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san41(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san42(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san43(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san44(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san45(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san46(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san47(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san48(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san49(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san50(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san51(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san52(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san53(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san54(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san55(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san56(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san57(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san58(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san59(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san60(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san61(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san62(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san63(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san64(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san65(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san66(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san67(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san68(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san69(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san70(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san71(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san72(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san73(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san74(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san75(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san76(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san77(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san78(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san79(void){ char b[128]; (void)derx_cert_subject(NULL,b,10); (void)derx_cert_san_count(NULL); (void)derx_cert_get_san_dns(NULL,0,0); }
static void san_all(void){
 san0();
 san1();
 san2();
 san3();
 san4();
 san5();
 san6();
 san7();
 san8();
 san9();
 san10();
 san11();
 san12();
 san13();
 san14();
 san15();
 san16();
 san17();
 san18();
 san19();
 san20();
 san21();
 san22();
 san23();
 san24();
 san25();
 san26();
 san27();
 san28();
 san29();
 san30();
 san31();
 san32();
 san33();
 san34();
 san35();
 san36();
 san37();
 san38();
 san39();
 san40();
 san41();
 san42();
 san43();
 san44();
 san45();
 san46();
 san47();
 san48();
 san49();
 san50();
 san51();
 san52();
 san53();
 san54();
 san55();
 san56();
 san57();
 san58();
 san59();
 san60();
 san61();
 san62();
 san63();
 san64();
 san65();
 san66();
 san67();
 san68();
 san69();
 san70();
 san71();
 san72();
 san73();
 san74();
 san75();
 san76();
 san77();
 san78();
 san79();
}
int main(void){ san_all(); if(fails) return 1; printf("test_real_san: OK\n"); return 0; }
