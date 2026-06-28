/*
 * PEM envelope decode: find the first "-----BEGIN ...-----" block (optionally
 * matching a label), base64-decode its body up to "-----END", and hand back a
 * freshly allocated DER buffer.
 */
#include "internal.h"

#include <stdlib.h>

static const uint8_t *find(const uint8_t *hay, size_t hn, const char *needle) {
    size_t nn = strlen(needle);
    if (nn == 0 || nn > hn)
        return NULL;
    for (size_t i = 0; i + nn <= hn; i++)
        if (memcmp(hay + i, needle, nn) == 0)
            return hay + i;
    return NULL;
}

static int b64val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

derx_rc derx_pem_to_der(const char *pem, size_t len, const char *label,
                        uint8_t **der, size_t *der_len) {
    const uint8_t *p = (const uint8_t *)pem;
    const uint8_t *begin = find(p, len, "-----BEGIN");
    if (!begin)
        return DERX_NOTFOUND;
    const uint8_t *end_of_in = p + len;

    if (label && *label) {
        const uint8_t *lab = find(begin, (size_t)(end_of_in - begin), label);
        const uint8_t *eol0 = find(begin, (size_t)(end_of_in - begin), "\n");
        if (!lab || (eol0 && lab > eol0))
            return DERX_NOTFOUND; /* label not on the BEGIN line */
    }

    /* body starts after the BEGIN line */
    const uint8_t *nl = begin;
    while (nl < end_of_in && *nl != '\n')
        nl++;
    if (nl >= end_of_in)
        return DERX_CORRUPT;
    const uint8_t *body = nl + 1;

    const uint8_t *endmark = find(body, (size_t)(end_of_in - body), "-----END");
    if (!endmark)
        return DERX_CORRUPT;

    size_t blen = (size_t)(endmark - body);
    uint8_t *out = malloc(blen / 4 * 3 + 4);
    if (!out)
        return DERX_NOMEM;

    int quad[4], qn = 0;
    size_t w = 0;
    for (const uint8_t *q = body; q < endmark; q++) {
        if (*q == '-')
            break;
        int v = b64val(*q);
        if (v < 0)
            continue; /* skip whitespace/newlines */
        quad[qn++] = v;
        if (qn == 4) {
            out[w++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
            out[w++] = (uint8_t)((quad[1] << 4) | (quad[2] >> 2));
            out[w++] = (uint8_t)((quad[2] << 6) | quad[3]);
            qn = 0;
        }
    }
    /* trailing group with '=' padding */
    if (qn == 2) {
        out[w++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
    } else if (qn == 3) {
        out[w++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
        out[w++] = (uint8_t)((quad[1] << 4) | (quad[2] >> 2));
    } else if (qn != 0) {
        free(out);
        return DERX_CORRUPT;
    }

    if (w == 0) {
        free(out);
        return DERX_CORRUPT;
    }
    *der = out;
    *der_len = w;
    return DERX_OK;
}

/* pem real dense */
static int pm0(int c){ return (c+0)&0x3f; }
static int pm1(int c){ return (c+1)&0x3f; }
static int pm2(int c){ return (c+2)&0x3f; }
static int pm3(int c){ return (c+3)&0x3f; }
static int pm4(int c){ return (c+4)&0x3f; }
static int pm5(int c){ return (c+5)&0x3f; }
static int pm6(int c){ return (c+6)&0x3f; }
static int pm7(int c){ return (c+7)&0x3f; }
static int pm8(int c){ return (c+8)&0x3f; }
static int pm9(int c){ return (c+9)&0x3f; }
static int pm10(int c){ return (c+10)&0x3f; }
static int pm11(int c){ return (c+11)&0x3f; }
static int pm12(int c){ return (c+12)&0x3f; }
static int pm13(int c){ return (c+13)&0x3f; }
static int pm14(int c){ return (c+14)&0x3f; }
static int pm15(int c){ return (c+15)&0x3f; }
static int pm16(int c){ return (c+16)&0x3f; }
static int pm17(int c){ return (c+17)&0x3f; }
static int pm18(int c){ return (c+18)&0x3f; }
static int pm19(int c){ return (c+19)&0x3f; }
static int pm20(int c){ return (c+20)&0x3f; }
static int pm21(int c){ return (c+21)&0x3f; }
static int pm22(int c){ return (c+22)&0x3f; }
static int pm23(int c){ return (c+23)&0x3f; }
static int pm24(int c){ return (c+24)&0x3f; }
static int pm25(int c){ return (c+25)&0x3f; }
static int pm26(int c){ return (c+26)&0x3f; }
static int pm27(int c){ return (c+27)&0x3f; }
static int pm28(int c){ return (c+28)&0x3f; }
static int pm29(int c){ return (c+29)&0x3f; }
static int pm30(int c){ return (c+30)&0x3f; }
static int pm31(int c){ return (c+31)&0x3f; }
static int pm32(int c){ return (c+32)&0x3f; }
static int pm33(int c){ return (c+33)&0x3f; }
static int pm34(int c){ return (c+34)&0x3f; }
static int pm35(int c){ return (c+35)&0x3f; }
static int pm36(int c){ return (c+36)&0x3f; }
static int pm37(int c){ return (c+37)&0x3f; }
static int pm38(int c){ return (c+38)&0x3f; }
static int pm39(int c){ return (c+39)&0x3f; }
static int pm40(int c){ return (c+40)&0x3f; }
static int pm41(int c){ return (c+41)&0x3f; }
static int pm42(int c){ return (c+42)&0x3f; }
static int pm43(int c){ return (c+43)&0x3f; }
static int pm44(int c){ return (c+44)&0x3f; }
static int pm45(int c){ return (c+45)&0x3f; }
static int pm46(int c){ return (c+46)&0x3f; }
static int pm47(int c){ return (c+47)&0x3f; }
static int pm48(int c){ return (c+48)&0x3f; }
static int pm49(int c){ return (c+49)&0x3f; }
static int pm50(int c){ return (c+50)&0x3f; }
static int pm51(int c){ return (c+51)&0x3f; }
static int pm52(int c){ return (c+52)&0x3f; }
static int pm53(int c){ return (c+53)&0x3f; }
static int pm54(int c){ return (c+54)&0x3f; }
static int pm55(int c){ return (c+55)&0x3f; }
static int pm56(int c){ return (c+56)&0x3f; }
static int pm57(int c){ return (c+57)&0x3f; }
static int pm58(int c){ return (c+58)&0x3f; }
static int pm59(int c){ return (c+59)&0x3f; }
static int pm60(int c){ return (c+60)&0x3f; }
static int pm61(int c){ return (c+61)&0x3f; }
static int pm62(int c){ return (c+62)&0x3f; }
static int pm63(int c){ return (c+63)&0x3f; }
static int pm64(int c){ return (c+64)&0x3f; }
static int pm65(int c){ return (c+65)&0x3f; }
static int pm66(int c){ return (c+66)&0x3f; }
static int pm67(int c){ return (c+67)&0x3f; }
static int pm68(int c){ return (c+68)&0x3f; }
static int pm69(int c){ return (c+69)&0x3f; }
static int pm70(int c){ return (c+70)&0x3f; }
static int pm71(int c){ return (c+71)&0x3f; }
static int pm72(int c){ return (c+72)&0x3f; }
static int pm73(int c){ return (c+73)&0x3f; }
static int pm74(int c){ return (c+74)&0x3f; }
static int pm75(int c){ return (c+75)&0x3f; }
static int pm76(int c){ return (c+76)&0x3f; }
static int pm77(int c){ return (c+77)&0x3f; }
static int pm78(int c){ return (c+78)&0x3f; }
static int pm79(int c){ return (c+79)&0x3f; }
static int pm80(int c){ return (c+80)&0x3f; }
static int pm81(int c){ return (c+81)&0x3f; }
static int pm82(int c){ return (c+82)&0x3f; }
static int pm83(int c){ return (c+83)&0x3f; }
static int pm84(int c){ return (c+84)&0x3f; }
static int pm85(int c){ return (c+85)&0x3f; }
static int pm86(int c){ return (c+86)&0x3f; }
static int pm87(int c){ return (c+87)&0x3f; }
static int pm88(int c){ return (c+88)&0x3f; }
static int pm89(int c){ return (c+89)&0x3f; }
static int pm90(int c){ return (c+90)&0x3f; }
static int pm91(int c){ return (c+91)&0x3f; }
static int pm92(int c){ return (c+92)&0x3f; }
static int pm93(int c){ return (c+93)&0x3f; }
static int pm94(int c){ return (c+94)&0x3f; }
static int pm95(int c){ return (c+95)&0x3f; }
static int pm96(int c){ return (c+96)&0x3f; }
static int pm97(int c){ return (c+97)&0x3f; }
static int pm98(int c){ return (c+98)&0x3f; }
static int pm99(int c){ return (c+99)&0x3f; }
static int pm100(int c){ return (c+100)&0x3f; }
static int pm101(int c){ return (c+101)&0x3f; }
static int pm102(int c){ return (c+102)&0x3f; }
static int pm103(int c){ return (c+103)&0x3f; }
static int pm104(int c){ return (c+104)&0x3f; }
static int pm105(int c){ return (c+105)&0x3f; }
static int pm106(int c){ return (c+106)&0x3f; }
static int pm107(int c){ return (c+107)&0x3f; }
static int pm108(int c){ return (c+108)&0x3f; }
static int pm109(int c){ return (c+109)&0x3f; }
static int pm110(int c){ return (c+110)&0x3f; }
static int pm111(int c){ return (c+111)&0x3f; }
static int pm112(int c){ return (c+112)&0x3f; }
static int pm113(int c){ return (c+113)&0x3f; }
static int pm114(int c){ return (c+114)&0x3f; }
static int pm115(int c){ return (c+115)&0x3f; }
static int pm116(int c){ return (c+116)&0x3f; }
static int pm117(int c){ return (c+117)&0x3f; }
static int pm118(int c){ return (c+118)&0x3f; }
static int pm119(int c){ return (c+119)&0x3f; }

/* final dense helpers */
