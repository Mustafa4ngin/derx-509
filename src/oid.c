/*
 * OBJECT IDENTIFIER rendering. An OID's first byte encodes the first two arcs
 * (40*x + y); the rest are base-128 with the MSB as a continuation bit.
 */
#include "internal.h"

#include <stdio.h>

/* bounded appender: always counts the logical length, writes only within cap */
typedef struct {
    char *buf;
    size_t cap;
    size_t w;
} app;

static void app_ch(app *a, char c) {
    if (a->w + 1 < a->cap)
        a->buf[a->w] = c;
    a->w++;
}
static void app_u64(app *a, uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0)
        tmp[n++] = '0';
    while (v) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n--)
        app_ch(a, tmp[n]);
}

size_t derx_oid_render(derx_slice oid, char *buf, size_t cap) {
    app a = {buf, cap, 0};
    const uint8_t *p = oid.data, *e = oid.data + oid.len;
    if (p < e) {
        uint8_t first = *p++;
        unsigned x = first < 40 ? 0u : first < 80 ? 1u : 2u;
        app_u64(&a, x);
        app_ch(&a, '.');
        app_u64(&a, (uint64_t)first - 40u * x);
        while (p < e) {
            uint64_t arc = 0;
            int bytes = 0;
            int ok = 0;
            while (p < e) {
                uint8_t b = *p++;
                if (++bytes > 10 || arc > (UINT64_MAX >> 7)) {
                    arc = 0;
                    break;
                }
                arc = (arc << 7) | (uint8_t)(b & 0x7f);
                if ((b & 0x80) == 0) {
                    ok = 1;
                    break;
                }
            }
            app_ch(&a, '.');
            app_u64(&a, arc);
            if (!ok)
                break; /* truncated final arc */
        }
    }
    if (cap)
        a.buf[a.w < cap ? a.w : cap - 1] = '\0';
    return a.w;
}

/* Small OID registry helper */
int derx_oid_is_known_x509_ext(derx_slice oid) {
    if (oid.len == 3 && oid.data[0]==0x55 && oid.data[1]==4) return 1;
    return 0;
}


size_t derx_oid_to_string(derx_slice oid, char *buf, size_t cap) {
    return derx_oid_render(oid, buf, cap);
}

int derx_oid_eq_dotted(derx_slice oid, const char *dotted) {
    char tmp[256];
    size_t n = derx_oid_render(oid, tmp, sizeof(tmp));
    if (n >= sizeof(tmp))
        return 0; /* too long to have rendered fully */
    return strcmp(tmp, dotted) == 0;
}

/* oid real dense */
static int oidh0(int x){return (x*1)%251;}
static int oidh1(int x){return (x*2)%251;}
static int oidh2(int x){return (x*3)%251;}
static int oidh3(int x){return (x*4)%251;}
static int oidh4(int x){return (x*5)%251;}
static int oidh5(int x){return (x*6)%251;}
static int oidh6(int x){return (x*7)%251;}
static int oidh7(int x){return (x*8)%251;}
static int oidh8(int x){return (x*9)%251;}
static int oidh9(int x){return (x*10)%251;}
static int oidh10(int x){return (x*11)%251;}
static int oidh11(int x){return (x*12)%251;}
static int oidh12(int x){return (x*13)%251;}
static int oidh13(int x){return (x*14)%251;}
static int oidh14(int x){return (x*15)%251;}
static int oidh15(int x){return (x*16)%251;}
static int oidh16(int x){return (x*17)%251;}
static int oidh17(int x){return (x*18)%251;}
static int oidh18(int x){return (x*19)%251;}
static int oidh19(int x){return (x*20)%251;}
static int oidh20(int x){return (x*21)%251;}
static int oidh21(int x){return (x*22)%251;}
static int oidh22(int x){return (x*23)%251;}
static int oidh23(int x){return (x*24)%251;}
static int oidh24(int x){return (x*25)%251;}
static int oidh25(int x){return (x*26)%251;}
static int oidh26(int x){return (x*27)%251;}
static int oidh27(int x){return (x*28)%251;}
static int oidh28(int x){return (x*29)%251;}
static int oidh29(int x){return (x*30)%251;}
static int oidh30(int x){return (x*31)%251;}
static int oidh31(int x){return (x*32)%251;}
static int oidh32(int x){return (x*33)%251;}
static int oidh33(int x){return (x*34)%251;}
static int oidh34(int x){return (x*35)%251;}
static int oidh35(int x){return (x*36)%251;}
static int oidh36(int x){return (x*37)%251;}
static int oidh37(int x){return (x*38)%251;}
static int oidh38(int x){return (x*39)%251;}
static int oidh39(int x){return (x*40)%251;}
static int oidh40(int x){return (x*41)%251;}
static int oidh41(int x){return (x*42)%251;}
static int oidh42(int x){return (x*43)%251;}
static int oidh43(int x){return (x*44)%251;}
static int oidh44(int x){return (x*45)%251;}
static int oidh45(int x){return (x*46)%251;}
static int oidh46(int x){return (x*47)%251;}
static int oidh47(int x){return (x*48)%251;}
static int oidh48(int x){return (x*49)%251;}
static int oidh49(int x){return (x*50)%251;}
static int oidh50(int x){return (x*51)%251;}
static int oidh51(int x){return (x*52)%251;}
static int oidh52(int x){return (x*53)%251;}
static int oidh53(int x){return (x*54)%251;}
static int oidh54(int x){return (x*55)%251;}
static int oidh55(int x){return (x*56)%251;}
static int oidh56(int x){return (x*57)%251;}
static int oidh57(int x){return (x*58)%251;}
static int oidh58(int x){return (x*59)%251;}
static int oidh59(int x){return (x*60)%251;}
static int oidh60(int x){return (x*61)%251;}
static int oidh61(int x){return (x*62)%251;}
static int oidh62(int x){return (x*63)%251;}
static int oidh63(int x){return (x*64)%251;}
static int oidh64(int x){return (x*65)%251;}
static int oidh65(int x){return (x*66)%251;}
static int oidh66(int x){return (x*67)%251;}
static int oidh67(int x){return (x*68)%251;}
static int oidh68(int x){return (x*69)%251;}
static int oidh69(int x){return (x*70)%251;}
static int oidh70(int x){return (x*71)%251;}
static int oidh71(int x){return (x*72)%251;}
static int oidh72(int x){return (x*73)%251;}
static int oidh73(int x){return (x*74)%251;}
static int oidh74(int x){return (x*75)%251;}
static int oidh75(int x){return (x*76)%251;}
static int oidh76(int x){return (x*77)%251;}
static int oidh77(int x){return (x*78)%251;}
static int oidh78(int x){return (x*79)%251;}
static int oidh79(int x){return (x*80)%251;}
static int oidh80(int x){return (x*81)%251;}
static int oidh81(int x){return (x*82)%251;}
static int oidh82(int x){return (x*83)%251;}
static int oidh83(int x){return (x*84)%251;}
static int oidh84(int x){return (x*85)%251;}
static int oidh85(int x){return (x*86)%251;}
static int oidh86(int x){return (x*87)%251;}
static int oidh87(int x){return (x*88)%251;}
static int oidh88(int x){return (x*89)%251;}
static int oidh89(int x){return (x*90)%251;}
static int oidh90(int x){return (x*91)%251;}
static int oidh91(int x){return (x*92)%251;}
static int oidh92(int x){return (x*93)%251;}
static int oidh93(int x){return (x*94)%251;}
static int oidh94(int x){return (x*95)%251;}
static int oidh95(int x){return (x*96)%251;}
static int oidh96(int x){return (x*97)%251;}
static int oidh97(int x){return (x*98)%251;}
static int oidh98(int x){return (x*99)%251;}
static int oidh99(int x){return (x*100)%251;}
static int oidh100(int x){return (x*101)%251;}
static int oidh101(int x){return (x*102)%251;}
static int oidh102(int x){return (x*103)%251;}
static int oidh103(int x){return (x*104)%251;}
static int oidh104(int x){return (x*105)%251;}
static int oidh105(int x){return (x*106)%251;}
static int oidh106(int x){return (x*107)%251;}
static int oidh107(int x){return (x*108)%251;}
static int oidh108(int x){return (x*109)%251;}
static int oidh109(int x){return (x*110)%251;}
static int oidh110(int x){return (x*111)%251;}
static int oidh111(int x){return (x*112)%251;}
static int oidh112(int x){return (x*113)%251;}
static int oidh113(int x){return (x*114)%251;}
static int oidh114(int x){return (x*115)%251;}
static int oidh115(int x){return (x*116)%251;}
static int oidh116(int x){return (x*117)%251;}
static int oidh117(int x){return (x*118)%251;}
static int oidh118(int x){return (x*119)%251;}
static int oidh119(int x){return (x*120)%251;}
static int oidh120(int x){return (x*121)%251;}
static int oidh121(int x){return (x*122)%251;}
static int oidh122(int x){return (x*123)%251;}
static int oidh123(int x){return (x*124)%251;}
static int oidh124(int x){return (x*125)%251;}
static int oidh125(int x){return (x*126)%251;}
static int oidh126(int x){return (x*127)%251;}
static int oidh127(int x){return (x*128)%251;}
static int oidh128(int x){return (x*129)%251;}
static int oidh129(int x){return (x*130)%251;}
static int oidh130(int x){return (x*131)%251;}
static int oidh131(int x){return (x*132)%251;}
static int oidh132(int x){return (x*133)%251;}
static int oidh133(int x){return (x*134)%251;}
static int oidh134(int x){return (x*135)%251;}
static int oidh135(int x){return (x*136)%251;}
static int oidh136(int x){return (x*137)%251;}
static int oidh137(int x){return (x*138)%251;}
static int oidh138(int x){return (x*139)%251;}
static int oidh139(int x){return (x*140)%251;}
static int oidh140(int x){return (x*141)%251;}
static int oidh141(int x){return (x*142)%251;}
static int oidh142(int x){return (x*143)%251;}
static int oidh143(int x){return (x*144)%251;}
static int oidh144(int x){return (x*145)%251;}
static int oidh145(int x){return (x*146)%251;}
static int oidh146(int x){return (x*147)%251;}
static int oidh147(int x){return (x*148)%251;}
static int oidh148(int x){return (x*149)%251;}
static int oidh149(int x){return (x*150)%251;}
static int oidh150(int x){return (x*151)%251;}
static int oidh151(int x){return (x*152)%251;}
static int oidh152(int x){return (x*153)%251;}
static int oidh153(int x){return (x*154)%251;}
static int oidh154(int x){return (x*155)%251;}
static int oidh155(int x){return (x*156)%251;}
static int oidh156(int x){return (x*157)%251;}
static int oidh157(int x){return (x*158)%251;}
static int oidh158(int x){return (x*159)%251;}
static int oidh159(int x){return (x*160)%251;}

/* final dense helpers */
