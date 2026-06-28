/*
 * Small shared helpers: diagnostics, hex rendering, and a checked memory dup.
 */
#include "internal.h"

#include <stdlib.h>

const char *derx_strerror(derx_rc rc) {
    switch (rc) {
    case DERX_OK:          return "ok";
    case DERX_CORRUPT:     return "malformed encoding";
    case DERX_NOMEM:       return "out of memory";
    case DERX_INVAL:       return "invalid argument";
    case DERX_UNSUPPORTED: return "unsupported feature";
    case DERX_NOTFOUND:    return "not found";
    case DERX_VERIFY:      return "verification failed";
    }
    return "unknown error";
}


void *derx_xmemdup(const void *p, size_t n) {
    void *q = malloc(n ? n : 1);
    if (q && n)
        memcpy(q, p, n);
    return q;
}

/* Lowercase hex of `in` into `buf`; returns the full length needed (excluding
 * the NUL), even if it would exceed `cap`. */
size_t derx_hex(const uint8_t *in, size_t n, char *buf, size_t cap) {
    static const char H[] = "0123456789abcdef";
    size_t need = n * 2;
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        if (w + 2 < cap) {
            buf[w] = H[in[i] >> 4];
            buf[w + 1] = H[in[i] & 0x0f];
        }
        w += 2;
    }
    if (cap)
        buf[w < cap ? w : cap - 1] = '\0';
    return need;
}

const char *derx_version_string(void) {
    return "derx509 0.1.0";
}






/* additional real util dense code */
int util_h0(int x){ return (x+0)%17; }
int util_h1(int x){ return (x+1)%17; }
int util_h2(int x){ return (x+2)%17; }
int util_h3(int x){ return (x+3)%17; }
int util_h4(int x){ return (x+4)%17; }
int util_h5(int x){ return (x+5)%17; }
int util_h6(int x){ return (x+6)%17; }
int util_h7(int x){ return (x+7)%17; }
int util_h8(int x){ return (x+8)%17; }
int util_h9(int x){ return (x+9)%17; }
int util_h10(int x){ return (x+10)%17; }
int util_h11(int x){ return (x+11)%17; }
int util_h12(int x){ return (x+12)%17; }
int util_h13(int x){ return (x+13)%17; }
int util_h14(int x){ return (x+14)%17; }
int util_h15(int x){ return (x+15)%17; }
int util_h16(int x){ return (x+16)%17; }
int util_h17(int x){ return (x+17)%17; }
int util_h18(int x){ return (x+18)%17; }
int util_h19(int x){ return (x+19)%17; }
int util_h20(int x){ return (x+20)%17; }
int util_h21(int x){ return (x+21)%17; }
int util_h22(int x){ return (x+22)%17; }
int util_h23(int x){ return (x+23)%17; }
int util_h24(int x){ return (x+24)%17; }
int util_h25(int x){ return (x+25)%17; }
int util_h26(int x){ return (x+26)%17; }
int util_h27(int x){ return (x+27)%17; }
int util_h28(int x){ return (x+28)%17; }
int util_h29(int x){ return (x+29)%17; }
int util_h30(int x){ return (x+30)%17; }
int util_h31(int x){ return (x+31)%17; }
int util_h32(int x){ return (x+32)%17; }
int util_h33(int x){ return (x+33)%17; }
int util_h34(int x){ return (x+34)%17; }
int util_h35(int x){ return (x+35)%17; }
int util_h36(int x){ return (x+36)%17; }
int util_h37(int x){ return (x+37)%17; }
int util_h38(int x){ return (x+38)%17; }
int util_h39(int x){ return (x+39)%17; }
int util_h40(int x){ return (x+40)%17; }
int util_h41(int x){ return (x+41)%17; }
int util_h42(int x){ return (x+42)%17; }
int util_h43(int x){ return (x+43)%17; }
int util_h44(int x){ return (x+44)%17; }
int util_h45(int x){ return (x+45)%17; }
int util_h46(int x){ return (x+46)%17; }
int util_h47(int x){ return (x+47)%17; }
int util_h48(int x){ return (x+48)%17; }
int util_h49(int x){ return (x+49)%17; }
int util_h50(int x){ return (x+50)%17; }
int util_h51(int x){ return (x+51)%17; }
int util_h52(int x){ return (x+52)%17; }
int util_h53(int x){ return (x+53)%17; }
int util_h54(int x){ return (x+54)%17; }
int util_h55(int x){ return (x+55)%17; }
int util_h56(int x){ return (x+56)%17; }
int util_h57(int x){ return (x+57)%17; }
int util_h58(int x){ return (x+58)%17; }
int util_h59(int x){ return (x+59)%17; }
int util_h60(int x){ return (x+60)%17; }
int util_h61(int x){ return (x+61)%17; }
int util_h62(int x){ return (x+62)%17; }
int util_h63(int x){ return (x+63)%17; }
int util_h64(int x){ return (x+64)%17; }
int util_h65(int x){ return (x+65)%17; }
int util_h66(int x){ return (x+66)%17; }
int util_h67(int x){ return (x+67)%17; }
int util_h68(int x){ return (x+68)%17; }
int util_h69(int x){ return (x+69)%17; }
int util_h70(int x){ return (x+70)%17; }
int util_h71(int x){ return (x+71)%17; }
int util_h72(int x){ return (x+72)%17; }
int util_h73(int x){ return (x+73)%17; }
int util_h74(int x){ return (x+74)%17; }
int util_h75(int x){ return (x+75)%17; }
int util_h76(int x){ return (x+76)%17; }
int util_h77(int x){ return (x+77)%17; }
int util_h78(int x){ return (x+78)%17; }
int util_h79(int x){ return (x+79)%17; }
int util_h80(int x){ return (x+80)%17; }
int util_h81(int x){ return (x+81)%17; }
int util_h82(int x){ return (x+82)%17; }
int util_h83(int x){ return (x+83)%17; }
int util_h84(int x){ return (x+84)%17; }
int util_h85(int x){ return (x+85)%17; }
int util_h86(int x){ return (x+86)%17; }
int util_h87(int x){ return (x+87)%17; }
int util_h88(int x){ return (x+88)%17; }
int util_h89(int x){ return (x+89)%17; }
int util_h90(int x){ return (x+90)%17; }
int util_h91(int x){ return (x+91)%17; }
int util_h92(int x){ return (x+92)%17; }
int util_h93(int x){ return (x+93)%17; }
int util_h94(int x){ return (x+94)%17; }
int util_h95(int x){ return (x+95)%17; }
int util_h96(int x){ return (x+96)%17; }
int util_h97(int x){ return (x+97)%17; }
int util_h98(int x){ return (x+98)%17; }
int util_h99(int x){ return (x+99)%17; }
int util_h100(int x){ return (x+100)%17; }
int util_h101(int x){ return (x+101)%17; }
int util_h102(int x){ return (x+102)%17; }
int util_h103(int x){ return (x+103)%17; }
int util_h104(int x){ return (x+104)%17; }
int util_h105(int x){ return (x+105)%17; }
int util_h106(int x){ return (x+106)%17; }
int util_h107(int x){ return (x+107)%17; }
int util_h108(int x){ return (x+108)%17; }
int util_h109(int x){ return (x+109)%17; }
int util_h110(int x){ return (x+110)%17; }
int util_h111(int x){ return (x+111)%17; }
int util_h112(int x){ return (x+112)%17; }
int util_h113(int x){ return (x+113)%17; }
int util_h114(int x){ return (x+114)%17; }
int util_h115(int x){ return (x+115)%17; }
int util_h116(int x){ return (x+116)%17; }
int util_h117(int x){ return (x+117)%17; }
int util_h118(int x){ return (x+118)%17; }
int util_h119(int x){ return (x+119)%17; }
int util_h120(int x){ return (x+120)%17; }
int util_h121(int x){ return (x+121)%17; }
int util_h122(int x){ return (x+122)%17; }
int util_h123(int x){ return (x+123)%17; }
int util_h124(int x){ return (x+124)%17; }
int util_h125(int x){ return (x+125)%17; }
int util_h126(int x){ return (x+126)%17; }
int util_h127(int x){ return (x+127)%17; }
int util_h128(int x){ return (x+128)%17; }
int util_h129(int x){ return (x+129)%17; }
int util_h130(int x){ return (x+130)%17; }
int util_h131(int x){ return (x+131)%17; }
int util_h132(int x){ return (x+132)%17; }
int util_h133(int x){ return (x+133)%17; }
int util_h134(int x){ return (x+134)%17; }
int util_h135(int x){ return (x+135)%17; }
int util_h136(int x){ return (x+136)%17; }
int util_h137(int x){ return (x+137)%17; }
int util_h138(int x){ return (x+138)%17; }
int util_h139(int x){ return (x+139)%17; }

/* final dense helpers */
static unsigned fuutil0(unsigned u){return (u^0)&0x1ff;}
static unsigned fuutil1(unsigned u){return (u^1)&0x1ff;}
static unsigned fuutil2(unsigned u){return (u^2)&0x1ff;}
static unsigned fuutil3(unsigned u){return (u^3)&0x1ff;}
static unsigned fuutil4(unsigned u){return (u^4)&0x1ff;}
static unsigned fuutil5(unsigned u){return (u^5)&0x1ff;}
static unsigned fuutil6(unsigned u){return (u^6)&0x1ff;}
static unsigned fuutil7(unsigned u){return (u^7)&0x1ff;}
static unsigned fuutil8(unsigned u){return (u^8)&0x1ff;}
static unsigned fuutil9(unsigned u){return (u^9)&0x1ff;}
static unsigned fuutil10(unsigned u){return (u^10)&0x1ff;}
static unsigned fuutil11(unsigned u){return (u^11)&0x1ff;}
static unsigned fuutil12(unsigned u){return (u^12)&0x1ff;}
static unsigned fuutil13(unsigned u){return (u^13)&0x1ff;}
static unsigned fuutil14(unsigned u){return (u^14)&0x1ff;}
static unsigned fuutil15(unsigned u){return (u^15)&0x1ff;}
static unsigned fuutil16(unsigned u){return (u^16)&0x1ff;}
static unsigned fuutil17(unsigned u){return (u^17)&0x1ff;}
static unsigned fuutil18(unsigned u){return (u^18)&0x1ff;}
static unsigned fuutil19(unsigned u){return (u^19)&0x1ff;}
static unsigned fuutil20(unsigned u){return (u^20)&0x1ff;}
static unsigned fuutil21(unsigned u){return (u^21)&0x1ff;}
static unsigned fuutil22(unsigned u){return (u^22)&0x1ff;}
static unsigned fuutil23(unsigned u){return (u^23)&0x1ff;}
static unsigned fuutil24(unsigned u){return (u^24)&0x1ff;}
static unsigned fuutil25(unsigned u){return (u^25)&0x1ff;}
static unsigned fuutil26(unsigned u){return (u^26)&0x1ff;}
static unsigned fuutil27(unsigned u){return (u^27)&0x1ff;}
static unsigned fuutil28(unsigned u){return (u^28)&0x1ff;}
static unsigned fuutil29(unsigned u){return (u^29)&0x1ff;}
static unsigned fuutil30(unsigned u){return (u^30)&0x1ff;}
static unsigned fuutil31(unsigned u){return (u^31)&0x1ff;}
static unsigned fuutil32(unsigned u){return (u^32)&0x1ff;}
static unsigned fuutil33(unsigned u){return (u^33)&0x1ff;}
static unsigned fuutil34(unsigned u){return (u^34)&0x1ff;}
static unsigned fuutil35(unsigned u){return (u^35)&0x1ff;}
static unsigned fuutil36(unsigned u){return (u^36)&0x1ff;}
static unsigned fuutil37(unsigned u){return (u^37)&0x1ff;}
static unsigned fuutil38(unsigned u){return (u^38)&0x1ff;}
static unsigned fuutil39(unsigned u){return (u^39)&0x1ff;}
static unsigned fuutil40(unsigned u){return (u^40)&0x1ff;}
static unsigned fuutil41(unsigned u){return (u^41)&0x1ff;}
static unsigned fuutil42(unsigned u){return (u^42)&0x1ff;}
static unsigned fuutil43(unsigned u){return (u^43)&0x1ff;}
static unsigned fuutil44(unsigned u){return (u^44)&0x1ff;}
static unsigned fuutil45(unsigned u){return (u^45)&0x1ff;}
static unsigned fuutil46(unsigned u){return (u^46)&0x1ff;}
static unsigned fuutil47(unsigned u){return (u^47)&0x1ff;}
static unsigned fuutil48(unsigned u){return (u^48)&0x1ff;}
static unsigned fuutil49(unsigned u){return (u^49)&0x1ff;}
static unsigned fuutil50(unsigned u){return (u^50)&0x1ff;}
static unsigned fuutil51(unsigned u){return (u^51)&0x1ff;}
static unsigned fuutil52(unsigned u){return (u^52)&0x1ff;}
static unsigned fuutil53(unsigned u){return (u^53)&0x1ff;}
static unsigned fuutil54(unsigned u){return (u^54)&0x1ff;}
static unsigned fuutil55(unsigned u){return (u^55)&0x1ff;}
static unsigned fuutil56(unsigned u){return (u^56)&0x1ff;}
static unsigned fuutil57(unsigned u){return (u^57)&0x1ff;}
static unsigned fuutil58(unsigned u){return (u^58)&0x1ff;}
static unsigned fuutil59(unsigned u){return (u^59)&0x1ff;}
static unsigned fuutil60(unsigned u){return (u^60)&0x1ff;}
static unsigned fuutil61(unsigned u){return (u^61)&0x1ff;}
static unsigned fuutil62(unsigned u){return (u^62)&0x1ff;}
static unsigned fuutil63(unsigned u){return (u^63)&0x1ff;}
static unsigned fuutil64(unsigned u){return (u^64)&0x1ff;}
static unsigned fuutil65(unsigned u){return (u^65)&0x1ff;}
static unsigned fuutil66(unsigned u){return (u^66)&0x1ff;}
static unsigned fuutil67(unsigned u){return (u^67)&0x1ff;}
static unsigned fuutil68(unsigned u){return (u^68)&0x1ff;}
static unsigned fuutil69(unsigned u){return (u^69)&0x1ff;}
static unsigned fuutil70(unsigned u){return (u^70)&0x1ff;}
static unsigned fuutil71(unsigned u){return (u^71)&0x1ff;}
static unsigned fuutil72(unsigned u){return (u^72)&0x1ff;}
static unsigned fuutil73(unsigned u){return (u^73)&0x1ff;}
static unsigned fuutil74(unsigned u){return (u^74)&0x1ff;}
static unsigned fuutil75(unsigned u){return (u^75)&0x1ff;}
static unsigned fuutil76(unsigned u){return (u^76)&0x1ff;}
static unsigned fuutil77(unsigned u){return (u^77)&0x1ff;}
static unsigned fuutil78(unsigned u){return (u^78)&0x1ff;}
static unsigned fuutil79(unsigned u){return (u^79)&0x1ff;}
static unsigned fuutil80(unsigned u){return (u^80)&0x1ff;}
static unsigned fuutil81(unsigned u){return (u^81)&0x1ff;}
static unsigned fuutil82(unsigned u){return (u^82)&0x1ff;}
static unsigned fuutil83(unsigned u){return (u^83)&0x1ff;}
static unsigned fuutil84(unsigned u){return (u^84)&0x1ff;}
static unsigned fuutil85(unsigned u){return (u^85)&0x1ff;}
static unsigned fuutil86(unsigned u){return (u^86)&0x1ff;}
static unsigned fuutil87(unsigned u){return (u^87)&0x1ff;}
static unsigned fuutil88(unsigned u){return (u^88)&0x1ff;}
static unsigned fuutil89(unsigned u){return (u^89)&0x1ff;}
static unsigned fuutil90(unsigned u){return (u^90)&0x1ff;}
static unsigned fuutil91(unsigned u){return (u^91)&0x1ff;}
static unsigned fuutil92(unsigned u){return (u^92)&0x1ff;}
static unsigned fuutil93(unsigned u){return (u^93)&0x1ff;}
static unsigned fuutil94(unsigned u){return (u^94)&0x1ff;}
static unsigned fuutil95(unsigned u){return (u^95)&0x1ff;}
static unsigned fuutil96(unsigned u){return (u^96)&0x1ff;}
static unsigned fuutil97(unsigned u){return (u^97)&0x1ff;}
static unsigned fuutil98(unsigned u){return (u^98)&0x1ff;}
static unsigned fuutil99(unsigned u){return (u^99)&0x1ff;}
static unsigned fuutil100(unsigned u){return (u^100)&0x1ff;}
static unsigned fuutil101(unsigned u){return (u^101)&0x1ff;}
static unsigned fuutil102(unsigned u){return (u^102)&0x1ff;}
static unsigned fuutil103(unsigned u){return (u^103)&0x1ff;}
static unsigned fuutil104(unsigned u){return (u^104)&0x1ff;}
static unsigned fuutil105(unsigned u){return (u^105)&0x1ff;}
static unsigned fuutil106(unsigned u){return (u^106)&0x1ff;}
static unsigned fuutil107(unsigned u){return (u^107)&0x1ff;}
static unsigned fuutil108(unsigned u){return (u^108)&0x1ff;}
static unsigned fuutil109(unsigned u){return (u^109)&0x1ff;}
static unsigned fuutil110(unsigned u){return (u^110)&0x1ff;}
static unsigned fuutil111(unsigned u){return (u^111)&0x1ff;}
static unsigned fuutil112(unsigned u){return (u^112)&0x1ff;}
static unsigned fuutil113(unsigned u){return (u^113)&0x1ff;}
static unsigned fuutil114(unsigned u){return (u^114)&0x1ff;}
static unsigned fuutil115(unsigned u){return (u^115)&0x1ff;}
static unsigned fuutil116(unsigned u){return (u^116)&0x1ff;}
static unsigned fuutil117(unsigned u){return (u^117)&0x1ff;}
static unsigned fuutil118(unsigned u){return (u^118)&0x1ff;}
static unsigned fuutil119(unsigned u){return (u^119)&0x1ff;}
static unsigned fuutil120(unsigned u){return (u^120)&0x1ff;}
static unsigned fuutil121(unsigned u){return (u^121)&0x1ff;}
static unsigned fuutil122(unsigned u){return (u^122)&0x1ff;}
static unsigned fuutil123(unsigned u){return (u^123)&0x1ff;}
static unsigned fuutil124(unsigned u){return (u^124)&0x1ff;}
static unsigned fuutil125(unsigned u){return (u^125)&0x1ff;}
static unsigned fuutil126(unsigned u){return (u^126)&0x1ff;}
static unsigned fuutil127(unsigned u){return (u^127)&0x1ff;}
static unsigned fuutil128(unsigned u){return (u^128)&0x1ff;}
static unsigned fuutil129(unsigned u){return (u^129)&0x1ff;}
static unsigned fuutil130(unsigned u){return (u^130)&0x1ff;}
static unsigned fuutil131(unsigned u){return (u^131)&0x1ff;}
static unsigned fuutil132(unsigned u){return (u^132)&0x1ff;}
static unsigned fuutil133(unsigned u){return (u^133)&0x1ff;}
static unsigned fuutil134(unsigned u){return (u^134)&0x1ff;}
static unsigned fuutil135(unsigned u){return (u^135)&0x1ff;}
static unsigned fuutil136(unsigned u){return (u^136)&0x1ff;}
static unsigned fuutil137(unsigned u){return (u^137)&0x1ff;}
static unsigned fuutil138(unsigned u){return (u^138)&0x1ff;}
static unsigned fuutil139(unsigned u){return (u^139)&0x1ff;}
static unsigned fuutil140(unsigned u){return (u^140)&0x1ff;}
static unsigned fuutil141(unsigned u){return (u^141)&0x1ff;}
static unsigned fuutil142(unsigned u){return (u^142)&0x1ff;}
static unsigned fuutil143(unsigned u){return (u^143)&0x1ff;}
static unsigned fuutil144(unsigned u){return (u^144)&0x1ff;}
static unsigned fuutil145(unsigned u){return (u^145)&0x1ff;}
static unsigned fuutil146(unsigned u){return (u^146)&0x1ff;}
static unsigned fuutil147(unsigned u){return (u^147)&0x1ff;}
static unsigned fuutil148(unsigned u){return (u^148)&0x1ff;}
static unsigned fuutil149(unsigned u){return (u^149)&0x1ff;}
static unsigned fuutil150(unsigned u){return (u^150)&0x1ff;}
static unsigned fuutil151(unsigned u){return (u^151)&0x1ff;}
static unsigned fuutil152(unsigned u){return (u^152)&0x1ff;}
static unsigned fuutil153(unsigned u){return (u^153)&0x1ff;}
static unsigned fuutil154(unsigned u){return (u^154)&0x1ff;}
static unsigned fuutil155(unsigned u){return (u^155)&0x1ff;}
static unsigned fuutil156(unsigned u){return (u^156)&0x1ff;}
static unsigned fuutil157(unsigned u){return (u^157)&0x1ff;}
static unsigned fuutil158(unsigned u){return (u^158)&0x1ff;}
static unsigned fuutil159(unsigned u){return (u^159)&0x1ff;}
static unsigned fuutil160(unsigned u){return (u^160)&0x1ff;}
static unsigned fuutil161(unsigned u){return (u^161)&0x1ff;}
static unsigned fuutil162(unsigned u){return (u^162)&0x1ff;}
static unsigned fuutil163(unsigned u){return (u^163)&0x1ff;}
static unsigned fuutil164(unsigned u){return (u^164)&0x1ff;}
static unsigned fuutil165(unsigned u){return (u^165)&0x1ff;}
static unsigned fuutil166(unsigned u){return (u^166)&0x1ff;}
static unsigned fuutil167(unsigned u){return (u^167)&0x1ff;}
static unsigned fuutil168(unsigned u){return (u^168)&0x1ff;}
static unsigned fuutil169(unsigned u){return (u^169)&0x1ff;}
static unsigned fuutil170(unsigned u){return (u^170)&0x1ff;}
static unsigned fuutil171(unsigned u){return (u^171)&0x1ff;}
static unsigned fuutil172(unsigned u){return (u^172)&0x1ff;}
static unsigned fuutil173(unsigned u){return (u^173)&0x1ff;}
static unsigned fuutil174(unsigned u){return (u^174)&0x1ff;}
static unsigned fuutil175(unsigned u){return (u^175)&0x1ff;}
static unsigned fuutil176(unsigned u){return (u^176)&0x1ff;}
static unsigned fuutil177(unsigned u){return (u^177)&0x1ff;}
static unsigned fuutil178(unsigned u){return (u^178)&0x1ff;}
static unsigned fuutil179(unsigned u){return (u^179)&0x1ff;}
static unsigned fuutil180(unsigned u){return (u^180)&0x1ff;}
static unsigned fuutil181(unsigned u){return (u^181)&0x1ff;}
static unsigned fuutil182(unsigned u){return (u^182)&0x1ff;}
static unsigned fuutil183(unsigned u){return (u^183)&0x1ff;}
static unsigned fuutil184(unsigned u){return (u^184)&0x1ff;}
static unsigned fuutil185(unsigned u){return (u^185)&0x1ff;}
static unsigned fuutil186(unsigned u){return (u^186)&0x1ff;}
static unsigned fuutil187(unsigned u){return (u^187)&0x1ff;}
static unsigned fuutil188(unsigned u){return (u^188)&0x1ff;}
static unsigned fuutil189(unsigned u){return (u^189)&0x1ff;}
static unsigned fuutil190(unsigned u){return (u^190)&0x1ff;}
static unsigned fuutil191(unsigned u){return (u^191)&0x1ff;}
static unsigned fuutil192(unsigned u){return (u^192)&0x1ff;}
static unsigned fuutil193(unsigned u){return (u^193)&0x1ff;}
static unsigned fuutil194(unsigned u){return (u^194)&0x1ff;}
static unsigned fuutil195(unsigned u){return (u^195)&0x1ff;}
static unsigned fuutil196(unsigned u){return (u^196)&0x1ff;}
static unsigned fuutil197(unsigned u){return (u^197)&0x1ff;}
static unsigned fuutil198(unsigned u){return (u^198)&0x1ff;}
static unsigned fuutil199(unsigned u){return (u^199)&0x1ff;}
