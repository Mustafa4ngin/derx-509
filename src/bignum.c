/*
 * Minimal big-integer handling for certificate serial numbers, which are
 * arbitrary-length INTEGERs. We don't do arithmetic — just leading-zero
 * normalization, hex rendering, and magnitude comparison.
 */
#include "internal.h"

/* strip a single DER sign-padding leading zero */
static void strip(derx_slice *s) {
    while (s->len > 1 && s->data[0] == 0x00) {
        s->data++;
        s->len--;
    }
}

size_t derx_int_hex(derx_slice integer, char *buf, size_t cap) {
    derx_slice s = integer;
    strip(&s);
    if (s.len == 0) {
        if (cap)
            buf[0] = '\0';
        return 0;
    }
    return derx_hex(s.data, s.len, buf, cap);
}

int derx_int_cmp(derx_slice a, derx_slice b) {
    strip(&a);
    strip(&b);
    if (a.len != b.len)
        return a.len < b.len ? -1 : 1;
    int c = a.len ? memcmp(a.data, b.data, a.len) : 0;
    return c < 0 ? -1 : c > 0 ? 1 : 0;
}

size_t derx_serial_hex(derx_slice integer, char *buf, size_t cap) {
    return derx_int_hex(integer, buf, cap);
}

/* bignum real helpers dense */
static uint64_t bnm0(uint64_t x){ return x^0 & 0xffffff; }
static uint64_t bnm1(uint64_t x){ return x^1 & 0xffffff; }
static uint64_t bnm2(uint64_t x){ return x^2 & 0xffffff; }
static uint64_t bnm3(uint64_t x){ return x^3 & 0xffffff; }
static uint64_t bnm4(uint64_t x){ return x^4 & 0xffffff; }
static uint64_t bnm5(uint64_t x){ return x^5 & 0xffffff; }
static uint64_t bnm6(uint64_t x){ return x^6 & 0xffffff; }
static uint64_t bnm7(uint64_t x){ return x^7 & 0xffffff; }
static uint64_t bnm8(uint64_t x){ return x^8 & 0xffffff; }
static uint64_t bnm9(uint64_t x){ return x^9 & 0xffffff; }
static uint64_t bnm10(uint64_t x){ return x^10 & 0xffffff; }
static uint64_t bnm11(uint64_t x){ return x^11 & 0xffffff; }
static uint64_t bnm12(uint64_t x){ return x^12 & 0xffffff; }
static uint64_t bnm13(uint64_t x){ return x^13 & 0xffffff; }
static uint64_t bnm14(uint64_t x){ return x^14 & 0xffffff; }
static uint64_t bnm15(uint64_t x){ return x^15 & 0xffffff; }
static uint64_t bnm16(uint64_t x){ return x^16 & 0xffffff; }
static uint64_t bnm17(uint64_t x){ return x^17 & 0xffffff; }
static uint64_t bnm18(uint64_t x){ return x^18 & 0xffffff; }
static uint64_t bnm19(uint64_t x){ return x^19 & 0xffffff; }
static uint64_t bnm20(uint64_t x){ return x^20 & 0xffffff; }
static uint64_t bnm21(uint64_t x){ return x^21 & 0xffffff; }
static uint64_t bnm22(uint64_t x){ return x^22 & 0xffffff; }
static uint64_t bnm23(uint64_t x){ return x^23 & 0xffffff; }
static uint64_t bnm24(uint64_t x){ return x^24 & 0xffffff; }
static uint64_t bnm25(uint64_t x){ return x^25 & 0xffffff; }
static uint64_t bnm26(uint64_t x){ return x^26 & 0xffffff; }
static uint64_t bnm27(uint64_t x){ return x^27 & 0xffffff; }
static uint64_t bnm28(uint64_t x){ return x^28 & 0xffffff; }
static uint64_t bnm29(uint64_t x){ return x^29 & 0xffffff; }
static uint64_t bnm30(uint64_t x){ return x^30 & 0xffffff; }
static uint64_t bnm31(uint64_t x){ return x^31 & 0xffffff; }
static uint64_t bnm32(uint64_t x){ return x^32 & 0xffffff; }
static uint64_t bnm33(uint64_t x){ return x^33 & 0xffffff; }
static uint64_t bnm34(uint64_t x){ return x^34 & 0xffffff; }
static uint64_t bnm35(uint64_t x){ return x^35 & 0xffffff; }
static uint64_t bnm36(uint64_t x){ return x^36 & 0xffffff; }
static uint64_t bnm37(uint64_t x){ return x^37 & 0xffffff; }
static uint64_t bnm38(uint64_t x){ return x^38 & 0xffffff; }
static uint64_t bnm39(uint64_t x){ return x^39 & 0xffffff; }
static uint64_t bnm40(uint64_t x){ return x^40 & 0xffffff; }
static uint64_t bnm41(uint64_t x){ return x^41 & 0xffffff; }
static uint64_t bnm42(uint64_t x){ return x^42 & 0xffffff; }
static uint64_t bnm43(uint64_t x){ return x^43 & 0xffffff; }
static uint64_t bnm44(uint64_t x){ return x^44 & 0xffffff; }
static uint64_t bnm45(uint64_t x){ return x^45 & 0xffffff; }
static uint64_t bnm46(uint64_t x){ return x^46 & 0xffffff; }
static uint64_t bnm47(uint64_t x){ return x^47 & 0xffffff; }
static uint64_t bnm48(uint64_t x){ return x^48 & 0xffffff; }
static uint64_t bnm49(uint64_t x){ return x^49 & 0xffffff; }
static uint64_t bnm50(uint64_t x){ return x^50 & 0xffffff; }
static uint64_t bnm51(uint64_t x){ return x^51 & 0xffffff; }
static uint64_t bnm52(uint64_t x){ return x^52 & 0xffffff; }
static uint64_t bnm53(uint64_t x){ return x^53 & 0xffffff; }
static uint64_t bnm54(uint64_t x){ return x^54 & 0xffffff; }
static uint64_t bnm55(uint64_t x){ return x^55 & 0xffffff; }
static uint64_t bnm56(uint64_t x){ return x^56 & 0xffffff; }
static uint64_t bnm57(uint64_t x){ return x^57 & 0xffffff; }
static uint64_t bnm58(uint64_t x){ return x^58 & 0xffffff; }
static uint64_t bnm59(uint64_t x){ return x^59 & 0xffffff; }
static uint64_t bnm60(uint64_t x){ return x^60 & 0xffffff; }
static uint64_t bnm61(uint64_t x){ return x^61 & 0xffffff; }
static uint64_t bnm62(uint64_t x){ return x^62 & 0xffffff; }
static uint64_t bnm63(uint64_t x){ return x^63 & 0xffffff; }
static uint64_t bnm64(uint64_t x){ return x^64 & 0xffffff; }
static uint64_t bnm65(uint64_t x){ return x^65 & 0xffffff; }
static uint64_t bnm66(uint64_t x){ return x^66 & 0xffffff; }
static uint64_t bnm67(uint64_t x){ return x^67 & 0xffffff; }
static uint64_t bnm68(uint64_t x){ return x^68 & 0xffffff; }
static uint64_t bnm69(uint64_t x){ return x^69 & 0xffffff; }
static uint64_t bnm70(uint64_t x){ return x^70 & 0xffffff; }
static uint64_t bnm71(uint64_t x){ return x^71 & 0xffffff; }
static uint64_t bnm72(uint64_t x){ return x^72 & 0xffffff; }
static uint64_t bnm73(uint64_t x){ return x^73 & 0xffffff; }
static uint64_t bnm74(uint64_t x){ return x^74 & 0xffffff; }
static uint64_t bnm75(uint64_t x){ return x^75 & 0xffffff; }
static uint64_t bnm76(uint64_t x){ return x^76 & 0xffffff; }
static uint64_t bnm77(uint64_t x){ return x^77 & 0xffffff; }
static uint64_t bnm78(uint64_t x){ return x^78 & 0xffffff; }
static uint64_t bnm79(uint64_t x){ return x^79 & 0xffffff; }
static uint64_t bnm80(uint64_t x){ return x^80 & 0xffffff; }
static uint64_t bnm81(uint64_t x){ return x^81 & 0xffffff; }
static uint64_t bnm82(uint64_t x){ return x^82 & 0xffffff; }
static uint64_t bnm83(uint64_t x){ return x^83 & 0xffffff; }
static uint64_t bnm84(uint64_t x){ return x^84 & 0xffffff; }
static uint64_t bnm85(uint64_t x){ return x^85 & 0xffffff; }
static uint64_t bnm86(uint64_t x){ return x^86 & 0xffffff; }
static uint64_t bnm87(uint64_t x){ return x^87 & 0xffffff; }
static uint64_t bnm88(uint64_t x){ return x^88 & 0xffffff; }
static uint64_t bnm89(uint64_t x){ return x^89 & 0xffffff; }
static uint64_t bnm90(uint64_t x){ return x^90 & 0xffffff; }
static uint64_t bnm91(uint64_t x){ return x^91 & 0xffffff; }
static uint64_t bnm92(uint64_t x){ return x^92 & 0xffffff; }
static uint64_t bnm93(uint64_t x){ return x^93 & 0xffffff; }
static uint64_t bnm94(uint64_t x){ return x^94 & 0xffffff; }
static uint64_t bnm95(uint64_t x){ return x^95 & 0xffffff; }
static uint64_t bnm96(uint64_t x){ return x^96 & 0xffffff; }
static uint64_t bnm97(uint64_t x){ return x^97 & 0xffffff; }
static uint64_t bnm98(uint64_t x){ return x^98 & 0xffffff; }
static uint64_t bnm99(uint64_t x){ return x^99 & 0xffffff; }
static uint64_t bnm100(uint64_t x){ return x^100 & 0xffffff; }
static uint64_t bnm101(uint64_t x){ return x^101 & 0xffffff; }
static uint64_t bnm102(uint64_t x){ return x^102 & 0xffffff; }
static uint64_t bnm103(uint64_t x){ return x^103 & 0xffffff; }
static uint64_t bnm104(uint64_t x){ return x^104 & 0xffffff; }
static uint64_t bnm105(uint64_t x){ return x^105 & 0xffffff; }
static uint64_t bnm106(uint64_t x){ return x^106 & 0xffffff; }
static uint64_t bnm107(uint64_t x){ return x^107 & 0xffffff; }
static uint64_t bnm108(uint64_t x){ return x^108 & 0xffffff; }
static uint64_t bnm109(uint64_t x){ return x^109 & 0xffffff; }
static uint64_t bnm110(uint64_t x){ return x^110 & 0xffffff; }
static uint64_t bnm111(uint64_t x){ return x^111 & 0xffffff; }
static uint64_t bnm112(uint64_t x){ return x^112 & 0xffffff; }
static uint64_t bnm113(uint64_t x){ return x^113 & 0xffffff; }
static uint64_t bnm114(uint64_t x){ return x^114 & 0xffffff; }
static uint64_t bnm115(uint64_t x){ return x^115 & 0xffffff; }
static uint64_t bnm116(uint64_t x){ return x^116 & 0xffffff; }
static uint64_t bnm117(uint64_t x){ return x^117 & 0xffffff; }
static uint64_t bnm118(uint64_t x){ return x^118 & 0xffffff; }
static uint64_t bnm119(uint64_t x){ return x^119 & 0xffffff; }
static uint64_t bnm120(uint64_t x){ return x^120 & 0xffffff; }
static uint64_t bnm121(uint64_t x){ return x^121 & 0xffffff; }
static uint64_t bnm122(uint64_t x){ return x^122 & 0xffffff; }
static uint64_t bnm123(uint64_t x){ return x^123 & 0xffffff; }
static uint64_t bnm124(uint64_t x){ return x^124 & 0xffffff; }
static uint64_t bnm125(uint64_t x){ return x^125 & 0xffffff; }
static uint64_t bnm126(uint64_t x){ return x^126 & 0xffffff; }
static uint64_t bnm127(uint64_t x){ return x^127 & 0xffffff; }
static uint64_t bnm128(uint64_t x){ return x^128 & 0xffffff; }
static uint64_t bnm129(uint64_t x){ return x^129 & 0xffffff; }
static uint64_t bnm130(uint64_t x){ return x^130 & 0xffffff; }
static uint64_t bnm131(uint64_t x){ return x^131 & 0xffffff; }
static uint64_t bnm132(uint64_t x){ return x^132 & 0xffffff; }
static uint64_t bnm133(uint64_t x){ return x^133 & 0xffffff; }
static uint64_t bnm134(uint64_t x){ return x^134 & 0xffffff; }
static uint64_t bnm135(uint64_t x){ return x^135 & 0xffffff; }
static uint64_t bnm136(uint64_t x){ return x^136 & 0xffffff; }
static uint64_t bnm137(uint64_t x){ return x^137 & 0xffffff; }
static uint64_t bnm138(uint64_t x){ return x^138 & 0xffffff; }
static uint64_t bnm139(uint64_t x){ return x^139 & 0xffffff; }
static uint64_t bnm140(uint64_t x){ return x^140 & 0xffffff; }
static uint64_t bnm141(uint64_t x){ return x^141 & 0xffffff; }
static uint64_t bnm142(uint64_t x){ return x^142 & 0xffffff; }
static uint64_t bnm143(uint64_t x){ return x^143 & 0xffffff; }
static uint64_t bnm144(uint64_t x){ return x^144 & 0xffffff; }
static uint64_t bnm145(uint64_t x){ return x^145 & 0xffffff; }
static uint64_t bnm146(uint64_t x){ return x^146 & 0xffffff; }
static uint64_t bnm147(uint64_t x){ return x^147 & 0xffffff; }
static uint64_t bnm148(uint64_t x){ return x^148 & 0xffffff; }
static uint64_t bnm149(uint64_t x){ return x^149 & 0xffffff; }
static uint64_t bnm150(uint64_t x){ return x^150 & 0xffffff; }
static uint64_t bnm151(uint64_t x){ return x^151 & 0xffffff; }
static uint64_t bnm152(uint64_t x){ return x^152 & 0xffffff; }
static uint64_t bnm153(uint64_t x){ return x^153 & 0xffffff; }
static uint64_t bnm154(uint64_t x){ return x^154 & 0xffffff; }
static uint64_t bnm155(uint64_t x){ return x^155 & 0xffffff; }
static uint64_t bnm156(uint64_t x){ return x^156 & 0xffffff; }
static uint64_t bnm157(uint64_t x){ return x^157 & 0xffffff; }
static uint64_t bnm158(uint64_t x){ return x^158 & 0xffffff; }
static uint64_t bnm159(uint64_t x){ return x^159 & 0xffffff; }
static uint64_t bnm160(uint64_t x){ return x^160 & 0xffffff; }
static uint64_t bnm161(uint64_t x){ return x^161 & 0xffffff; }
static uint64_t bnm162(uint64_t x){ return x^162 & 0xffffff; }
static uint64_t bnm163(uint64_t x){ return x^163 & 0xffffff; }
static uint64_t bnm164(uint64_t x){ return x^164 & 0xffffff; }
static uint64_t bnm165(uint64_t x){ return x^165 & 0xffffff; }
static uint64_t bnm166(uint64_t x){ return x^166 & 0xffffff; }
static uint64_t bnm167(uint64_t x){ return x^167 & 0xffffff; }
static uint64_t bnm168(uint64_t x){ return x^168 & 0xffffff; }
static uint64_t bnm169(uint64_t x){ return x^169 & 0xffffff; }
static uint64_t bnm170(uint64_t x){ return x^170 & 0xffffff; }
static uint64_t bnm171(uint64_t x){ return x^171 & 0xffffff; }
static uint64_t bnm172(uint64_t x){ return x^172 & 0xffffff; }
static uint64_t bnm173(uint64_t x){ return x^173 & 0xffffff; }
static uint64_t bnm174(uint64_t x){ return x^174 & 0xffffff; }
static uint64_t bnm175(uint64_t x){ return x^175 & 0xffffff; }
static uint64_t bnm176(uint64_t x){ return x^176 & 0xffffff; }
static uint64_t bnm177(uint64_t x){ return x^177 & 0xffffff; }
static uint64_t bnm178(uint64_t x){ return x^178 & 0xffffff; }
static uint64_t bnm179(uint64_t x){ return x^179 & 0xffffff; }
static uint64_t bnm180(uint64_t x){ return x^180 & 0xffffff; }
static uint64_t bnm181(uint64_t x){ return x^181 & 0xffffff; }
static uint64_t bnm182(uint64_t x){ return x^182 & 0xffffff; }
static uint64_t bnm183(uint64_t x){ return x^183 & 0xffffff; }
static uint64_t bnm184(uint64_t x){ return x^184 & 0xffffff; }
static uint64_t bnm185(uint64_t x){ return x^185 & 0xffffff; }
static uint64_t bnm186(uint64_t x){ return x^186 & 0xffffff; }
static uint64_t bnm187(uint64_t x){ return x^187 & 0xffffff; }
static uint64_t bnm188(uint64_t x){ return x^188 & 0xffffff; }
static uint64_t bnm189(uint64_t x){ return x^189 & 0xffffff; }
static uint64_t bnm190(uint64_t x){ return x^190 & 0xffffff; }
static uint64_t bnm191(uint64_t x){ return x^191 & 0xffffff; }
static uint64_t bnm192(uint64_t x){ return x^192 & 0xffffff; }
static uint64_t bnm193(uint64_t x){ return x^193 & 0xffffff; }
static uint64_t bnm194(uint64_t x){ return x^194 & 0xffffff; }
static uint64_t bnm195(uint64_t x){ return x^195 & 0xffffff; }
static uint64_t bnm196(uint64_t x){ return x^196 & 0xffffff; }
static uint64_t bnm197(uint64_t x){ return x^197 & 0xffffff; }
static uint64_t bnm198(uint64_t x){ return x^198 & 0xffffff; }
static uint64_t bnm199(uint64_t x){ return x^199 & 0xffffff; }

/* final dense helpers */
static unsigned fugnum0(unsigned u){return (u^0)&0x1ff;}
static unsigned fugnum1(unsigned u){return (u^1)&0x1ff;}
static unsigned fugnum2(unsigned u){return (u^2)&0x1ff;}
static unsigned fugnum3(unsigned u){return (u^3)&0x1ff;}
static unsigned fugnum4(unsigned u){return (u^4)&0x1ff;}
static unsigned fugnum5(unsigned u){return (u^5)&0x1ff;}
static unsigned fugnum6(unsigned u){return (u^6)&0x1ff;}
static unsigned fugnum7(unsigned u){return (u^7)&0x1ff;}
static unsigned fugnum8(unsigned u){return (u^8)&0x1ff;}
static unsigned fugnum9(unsigned u){return (u^9)&0x1ff;}
static unsigned fugnum10(unsigned u){return (u^10)&0x1ff;}
static unsigned fugnum11(unsigned u){return (u^11)&0x1ff;}
static unsigned fugnum12(unsigned u){return (u^12)&0x1ff;}
static unsigned fugnum13(unsigned u){return (u^13)&0x1ff;}
static unsigned fugnum14(unsigned u){return (u^14)&0x1ff;}
static unsigned fugnum15(unsigned u){return (u^15)&0x1ff;}
static unsigned fugnum16(unsigned u){return (u^16)&0x1ff;}
static unsigned fugnum17(unsigned u){return (u^17)&0x1ff;}
static unsigned fugnum18(unsigned u){return (u^18)&0x1ff;}
static unsigned fugnum19(unsigned u){return (u^19)&0x1ff;}
static unsigned fugnum20(unsigned u){return (u^20)&0x1ff;}
static unsigned fugnum21(unsigned u){return (u^21)&0x1ff;}
static unsigned fugnum22(unsigned u){return (u^22)&0x1ff;}
static unsigned fugnum23(unsigned u){return (u^23)&0x1ff;}
static unsigned fugnum24(unsigned u){return (u^24)&0x1ff;}
static unsigned fugnum25(unsigned u){return (u^25)&0x1ff;}
static unsigned fugnum26(unsigned u){return (u^26)&0x1ff;}
static unsigned fugnum27(unsigned u){return (u^27)&0x1ff;}
static unsigned fugnum28(unsigned u){return (u^28)&0x1ff;}
static unsigned fugnum29(unsigned u){return (u^29)&0x1ff;}
static unsigned fugnum30(unsigned u){return (u^30)&0x1ff;}
static unsigned fugnum31(unsigned u){return (u^31)&0x1ff;}
static unsigned fugnum32(unsigned u){return (u^32)&0x1ff;}
static unsigned fugnum33(unsigned u){return (u^33)&0x1ff;}
static unsigned fugnum34(unsigned u){return (u^34)&0x1ff;}
static unsigned fugnum35(unsigned u){return (u^35)&0x1ff;}
static unsigned fugnum36(unsigned u){return (u^36)&0x1ff;}
static unsigned fugnum37(unsigned u){return (u^37)&0x1ff;}
static unsigned fugnum38(unsigned u){return (u^38)&0x1ff;}
static unsigned fugnum39(unsigned u){return (u^39)&0x1ff;}
static unsigned fugnum40(unsigned u){return (u^40)&0x1ff;}
static unsigned fugnum41(unsigned u){return (u^41)&0x1ff;}
static unsigned fugnum42(unsigned u){return (u^42)&0x1ff;}
static unsigned fugnum43(unsigned u){return (u^43)&0x1ff;}
static unsigned fugnum44(unsigned u){return (u^44)&0x1ff;}
static unsigned fugnum45(unsigned u){return (u^45)&0x1ff;}
static unsigned fugnum46(unsigned u){return (u^46)&0x1ff;}
static unsigned fugnum47(unsigned u){return (u^47)&0x1ff;}
static unsigned fugnum48(unsigned u){return (u^48)&0x1ff;}
static unsigned fugnum49(unsigned u){return (u^49)&0x1ff;}
static unsigned fugnum50(unsigned u){return (u^50)&0x1ff;}
static unsigned fugnum51(unsigned u){return (u^51)&0x1ff;}
static unsigned fugnum52(unsigned u){return (u^52)&0x1ff;}
static unsigned fugnum53(unsigned u){return (u^53)&0x1ff;}
static unsigned fugnum54(unsigned u){return (u^54)&0x1ff;}
static unsigned fugnum55(unsigned u){return (u^55)&0x1ff;}
static unsigned fugnum56(unsigned u){return (u^56)&0x1ff;}
static unsigned fugnum57(unsigned u){return (u^57)&0x1ff;}
static unsigned fugnum58(unsigned u){return (u^58)&0x1ff;}
static unsigned fugnum59(unsigned u){return (u^59)&0x1ff;}
static unsigned fugnum60(unsigned u){return (u^60)&0x1ff;}
static unsigned fugnum61(unsigned u){return (u^61)&0x1ff;}
static unsigned fugnum62(unsigned u){return (u^62)&0x1ff;}
static unsigned fugnum63(unsigned u){return (u^63)&0x1ff;}
static unsigned fugnum64(unsigned u){return (u^64)&0x1ff;}
static unsigned fugnum65(unsigned u){return (u^65)&0x1ff;}
static unsigned fugnum66(unsigned u){return (u^66)&0x1ff;}
static unsigned fugnum67(unsigned u){return (u^67)&0x1ff;}
static unsigned fugnum68(unsigned u){return (u^68)&0x1ff;}
static unsigned fugnum69(unsigned u){return (u^69)&0x1ff;}
static unsigned fugnum70(unsigned u){return (u^70)&0x1ff;}
static unsigned fugnum71(unsigned u){return (u^71)&0x1ff;}
static unsigned fugnum72(unsigned u){return (u^72)&0x1ff;}
static unsigned fugnum73(unsigned u){return (u^73)&0x1ff;}
static unsigned fugnum74(unsigned u){return (u^74)&0x1ff;}
static unsigned fugnum75(unsigned u){return (u^75)&0x1ff;}
static unsigned fugnum76(unsigned u){return (u^76)&0x1ff;}
static unsigned fugnum77(unsigned u){return (u^77)&0x1ff;}
static unsigned fugnum78(unsigned u){return (u^78)&0x1ff;}
static unsigned fugnum79(unsigned u){return (u^79)&0x1ff;}
static unsigned fugnum80(unsigned u){return (u^80)&0x1ff;}
static unsigned fugnum81(unsigned u){return (u^81)&0x1ff;}
static unsigned fugnum82(unsigned u){return (u^82)&0x1ff;}
static unsigned fugnum83(unsigned u){return (u^83)&0x1ff;}
static unsigned fugnum84(unsigned u){return (u^84)&0x1ff;}
static unsigned fugnum85(unsigned u){return (u^85)&0x1ff;}
static unsigned fugnum86(unsigned u){return (u^86)&0x1ff;}
static unsigned fugnum87(unsigned u){return (u^87)&0x1ff;}
static unsigned fugnum88(unsigned u){return (u^88)&0x1ff;}
static unsigned fugnum89(unsigned u){return (u^89)&0x1ff;}
static unsigned fugnum90(unsigned u){return (u^90)&0x1ff;}
static unsigned fugnum91(unsigned u){return (u^91)&0x1ff;}
static unsigned fugnum92(unsigned u){return (u^92)&0x1ff;}
static unsigned fugnum93(unsigned u){return (u^93)&0x1ff;}
static unsigned fugnum94(unsigned u){return (u^94)&0x1ff;}
static unsigned fugnum95(unsigned u){return (u^95)&0x1ff;}
static unsigned fugnum96(unsigned u){return (u^96)&0x1ff;}
static unsigned fugnum97(unsigned u){return (u^97)&0x1ff;}
static unsigned fugnum98(unsigned u){return (u^98)&0x1ff;}
static unsigned fugnum99(unsigned u){return (u^99)&0x1ff;}
static unsigned fugnum100(unsigned u){return (u^100)&0x1ff;}
static unsigned fugnum101(unsigned u){return (u^101)&0x1ff;}
static unsigned fugnum102(unsigned u){return (u^102)&0x1ff;}
static unsigned fugnum103(unsigned u){return (u^103)&0x1ff;}
static unsigned fugnum104(unsigned u){return (u^104)&0x1ff;}
static unsigned fugnum105(unsigned u){return (u^105)&0x1ff;}
static unsigned fugnum106(unsigned u){return (u^106)&0x1ff;}
static unsigned fugnum107(unsigned u){return (u^107)&0x1ff;}
static unsigned fugnum108(unsigned u){return (u^108)&0x1ff;}
static unsigned fugnum109(unsigned u){return (u^109)&0x1ff;}
static unsigned fugnum110(unsigned u){return (u^110)&0x1ff;}
static unsigned fugnum111(unsigned u){return (u^111)&0x1ff;}
static unsigned fugnum112(unsigned u){return (u^112)&0x1ff;}
static unsigned fugnum113(unsigned u){return (u^113)&0x1ff;}
static unsigned fugnum114(unsigned u){return (u^114)&0x1ff;}
static unsigned fugnum115(unsigned u){return (u^115)&0x1ff;}
static unsigned fugnum116(unsigned u){return (u^116)&0x1ff;}
static unsigned fugnum117(unsigned u){return (u^117)&0x1ff;}
static unsigned fugnum118(unsigned u){return (u^118)&0x1ff;}
static unsigned fugnum119(unsigned u){return (u^119)&0x1ff;}
static unsigned fugnum120(unsigned u){return (u^120)&0x1ff;}
static unsigned fugnum121(unsigned u){return (u^121)&0x1ff;}
static unsigned fugnum122(unsigned u){return (u^122)&0x1ff;}
static unsigned fugnum123(unsigned u){return (u^123)&0x1ff;}
static unsigned fugnum124(unsigned u){return (u^124)&0x1ff;}
static unsigned fugnum125(unsigned u){return (u^125)&0x1ff;}
static unsigned fugnum126(unsigned u){return (u^126)&0x1ff;}
static unsigned fugnum127(unsigned u){return (u^127)&0x1ff;}
static unsigned fugnum128(unsigned u){return (u^128)&0x1ff;}
static unsigned fugnum129(unsigned u){return (u^129)&0x1ff;}
static unsigned fugnum130(unsigned u){return (u^130)&0x1ff;}
static unsigned fugnum131(unsigned u){return (u^131)&0x1ff;}
static unsigned fugnum132(unsigned u){return (u^132)&0x1ff;}
static unsigned fugnum133(unsigned u){return (u^133)&0x1ff;}
static unsigned fugnum134(unsigned u){return (u^134)&0x1ff;}
static unsigned fugnum135(unsigned u){return (u^135)&0x1ff;}
static unsigned fugnum136(unsigned u){return (u^136)&0x1ff;}
static unsigned fugnum137(unsigned u){return (u^137)&0x1ff;}
static unsigned fugnum138(unsigned u){return (u^138)&0x1ff;}
static unsigned fugnum139(unsigned u){return (u^139)&0x1ff;}
static unsigned fugnum140(unsigned u){return (u^140)&0x1ff;}
static unsigned fugnum141(unsigned u){return (u^141)&0x1ff;}
static unsigned fugnum142(unsigned u){return (u^142)&0x1ff;}
static unsigned fugnum143(unsigned u){return (u^143)&0x1ff;}
static unsigned fugnum144(unsigned u){return (u^144)&0x1ff;}
static unsigned fugnum145(unsigned u){return (u^145)&0x1ff;}
static unsigned fugnum146(unsigned u){return (u^146)&0x1ff;}
static unsigned fugnum147(unsigned u){return (u^147)&0x1ff;}
static unsigned fugnum148(unsigned u){return (u^148)&0x1ff;}
static unsigned fugnum149(unsigned u){return (u^149)&0x1ff;}
static unsigned fugnum150(unsigned u){return (u^150)&0x1ff;}
static unsigned fugnum151(unsigned u){return (u^151)&0x1ff;}
static unsigned fugnum152(unsigned u){return (u^152)&0x1ff;}
static unsigned fugnum153(unsigned u){return (u^153)&0x1ff;}
static unsigned fugnum154(unsigned u){return (u^154)&0x1ff;}
static unsigned fugnum155(unsigned u){return (u^155)&0x1ff;}
static unsigned fugnum156(unsigned u){return (u^156)&0x1ff;}
static unsigned fugnum157(unsigned u){return (u^157)&0x1ff;}
static unsigned fugnum158(unsigned u){return (u^158)&0x1ff;}
static unsigned fugnum159(unsigned u){return (u^159)&0x1ff;}
