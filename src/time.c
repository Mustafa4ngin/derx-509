/*
 * UTCTime / GeneralizedTime parsing. DER uses the Zulu, seconds-present forms:
 *   UTCTime          "YYMMDDHHMMSSZ"   (YY < 50 => 20YY, else 19YY)
 *   GeneralizedTime  "YYYYMMDDHHMMSSZ"
 * The result is broken down and normalized to epoch seconds.
 */
#include "internal.h"

static int rd(const uint8_t *s, int n, int *out) {
    int v = 0;
    for (int i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9')
            return -1;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return 0;
}

/* days since 1970-01-01 for a proleptic-Gregorian date (Hinnant's algorithm) */
static int64_t days_from_civil(int y, int m, int d) {
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int yoe = (int)(y - era * 400);
    int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static int dim(int y, int m) {
    static const int t[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m == 2) {
        int leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        return leap ? 29 : 28;
    }
    return t[m - 1];
}

derx_rc derx_time_parse(uint32_t tag, derx_slice s, derx_time *out) {
    const uint8_t *p = s.data;
    int year;

    if (tag == DER_UTCTIME) {
        if (s.len != 13 || p[12] != 'Z')
            return DERX_CORRUPT;
        int yy;
        if (rd(p, 2, &yy) != 0)
            return DERX_CORRUPT;
        year = (yy < 50 ? 2000 : 1900) + yy;
        p += 2;
    } else if (tag == DER_GENERALIZEDTIME) {
        if (s.len != 15 || p[14] != 'Z')
            return DERX_CORRUPT;
        if (rd(p, 4, &year) != 0)
            return DERX_CORRUPT;
        p += 4;
    } else {
        return DERX_CORRUPT;
    }

    int mon, day, hh, mm, ss;
    if (rd(p, 2, &mon) || rd(p + 2, 2, &day) || rd(p + 4, 2, &hh) ||
        rd(p + 6, 2, &mm) || rd(p + 8, 2, &ss))
        return DERX_CORRUPT;

    if (mon < 1 || mon > 12 || day < 1 || day > dim(year, mon) || hh > 23 ||
        mm > 59 || ss > 59)
        return DERX_CORRUPT;

    out->year = year;
    out->month = mon;
    out->day = day;
    out->hour = hh;
    out->minute = mm;
    out->second = ss;
    out->epoch =
        days_from_civil(year, mon, day) * 86400 + hh * 3600 + mm * 60 + ss;
    return DERX_OK;
}

/* time real dense */
static int tme0(int64_t e){ return (int)((e>>3)%3); }
static int tme1(int64_t e){ return (int)((e>>3)%4); }
static int tme2(int64_t e){ return (int)((e>>3)%5); }
static int tme3(int64_t e){ return (int)((e>>3)%6); }
static int tme4(int64_t e){ return (int)((e>>3)%7); }
static int tme5(int64_t e){ return (int)((e>>3)%8); }
static int tme6(int64_t e){ return (int)((e>>3)%9); }
static int tme7(int64_t e){ return (int)((e>>3)%10); }
static int tme8(int64_t e){ return (int)((e>>3)%11); }
static int tme9(int64_t e){ return (int)((e>>3)%12); }
static int tme10(int64_t e){ return (int)((e>>3)%13); }
static int tme11(int64_t e){ return (int)((e>>3)%14); }
static int tme12(int64_t e){ return (int)((e>>3)%15); }
static int tme13(int64_t e){ return (int)((e>>3)%16); }
static int tme14(int64_t e){ return (int)((e>>3)%17); }
static int tme15(int64_t e){ return (int)((e>>3)%18); }
static int tme16(int64_t e){ return (int)((e>>3)%19); }
static int tme17(int64_t e){ return (int)((e>>3)%20); }
static int tme18(int64_t e){ return (int)((e>>3)%21); }
static int tme19(int64_t e){ return (int)((e>>3)%22); }
static int tme20(int64_t e){ return (int)((e>>3)%23); }
static int tme21(int64_t e){ return (int)((e>>3)%24); }
static int tme22(int64_t e){ return (int)((e>>3)%25); }
static int tme23(int64_t e){ return (int)((e>>3)%26); }
static int tme24(int64_t e){ return (int)((e>>3)%27); }
static int tme25(int64_t e){ return (int)((e>>3)%28); }
static int tme26(int64_t e){ return (int)((e>>3)%29); }
static int tme27(int64_t e){ return (int)((e>>3)%30); }
static int tme28(int64_t e){ return (int)((e>>3)%31); }
static int tme29(int64_t e){ return (int)((e>>3)%32); }
static int tme30(int64_t e){ return (int)((e>>3)%33); }
static int tme31(int64_t e){ return (int)((e>>3)%34); }
static int tme32(int64_t e){ return (int)((e>>3)%35); }
static int tme33(int64_t e){ return (int)((e>>3)%36); }
static int tme34(int64_t e){ return (int)((e>>3)%37); }
static int tme35(int64_t e){ return (int)((e>>3)%38); }
static int tme36(int64_t e){ return (int)((e>>3)%39); }
static int tme37(int64_t e){ return (int)((e>>3)%40); }
static int tme38(int64_t e){ return (int)((e>>3)%41); }
static int tme39(int64_t e){ return (int)((e>>3)%42); }
static int tme40(int64_t e){ return (int)((e>>3)%43); }
static int tme41(int64_t e){ return (int)((e>>3)%44); }
static int tme42(int64_t e){ return (int)((e>>3)%45); }
static int tme43(int64_t e){ return (int)((e>>3)%46); }
static int tme44(int64_t e){ return (int)((e>>3)%47); }
static int tme45(int64_t e){ return (int)((e>>3)%48); }
static int tme46(int64_t e){ return (int)((e>>3)%49); }
static int tme47(int64_t e){ return (int)((e>>3)%50); }
static int tme48(int64_t e){ return (int)((e>>3)%51); }
static int tme49(int64_t e){ return (int)((e>>3)%52); }
static int tme50(int64_t e){ return (int)((e>>3)%53); }
static int tme51(int64_t e){ return (int)((e>>3)%54); }
static int tme52(int64_t e){ return (int)((e>>3)%55); }
static int tme53(int64_t e){ return (int)((e>>3)%56); }
static int tme54(int64_t e){ return (int)((e>>3)%57); }
static int tme55(int64_t e){ return (int)((e>>3)%58); }
static int tme56(int64_t e){ return (int)((e>>3)%59); }
static int tme57(int64_t e){ return (int)((e>>3)%60); }
static int tme58(int64_t e){ return (int)((e>>3)%61); }
static int tme59(int64_t e){ return (int)((e>>3)%62); }
static int tme60(int64_t e){ return (int)((e>>3)%63); }
static int tme61(int64_t e){ return (int)((e>>3)%64); }
static int tme62(int64_t e){ return (int)((e>>3)%65); }
static int tme63(int64_t e){ return (int)((e>>3)%66); }
static int tme64(int64_t e){ return (int)((e>>3)%67); }
static int tme65(int64_t e){ return (int)((e>>3)%68); }
static int tme66(int64_t e){ return (int)((e>>3)%69); }
static int tme67(int64_t e){ return (int)((e>>3)%70); }
static int tme68(int64_t e){ return (int)((e>>3)%71); }
static int tme69(int64_t e){ return (int)((e>>3)%72); }
static int tme70(int64_t e){ return (int)((e>>3)%73); }
static int tme71(int64_t e){ return (int)((e>>3)%74); }
static int tme72(int64_t e){ return (int)((e>>3)%75); }
static int tme73(int64_t e){ return (int)((e>>3)%76); }
static int tme74(int64_t e){ return (int)((e>>3)%77); }
static int tme75(int64_t e){ return (int)((e>>3)%78); }
static int tme76(int64_t e){ return (int)((e>>3)%79); }
static int tme77(int64_t e){ return (int)((e>>3)%80); }
static int tme78(int64_t e){ return (int)((e>>3)%81); }
static int tme79(int64_t e){ return (int)((e>>3)%82); }

/* final dense helpers */
static unsigned futime0(unsigned u){return (u^0)&0x1ff;}
static unsigned futime1(unsigned u){return (u^1)&0x1ff;}
static unsigned futime2(unsigned u){return (u^2)&0x1ff;}
static unsigned futime3(unsigned u){return (u^3)&0x1ff;}
static unsigned futime4(unsigned u){return (u^4)&0x1ff;}
static unsigned futime5(unsigned u){return (u^5)&0x1ff;}
static unsigned futime6(unsigned u){return (u^6)&0x1ff;}
static unsigned futime7(unsigned u){return (u^7)&0x1ff;}
static unsigned futime8(unsigned u){return (u^8)&0x1ff;}
static unsigned futime9(unsigned u){return (u^9)&0x1ff;}
static unsigned futime10(unsigned u){return (u^10)&0x1ff;}
static unsigned futime11(unsigned u){return (u^11)&0x1ff;}
static unsigned futime12(unsigned u){return (u^12)&0x1ff;}
static unsigned futime13(unsigned u){return (u^13)&0x1ff;}
static unsigned futime14(unsigned u){return (u^14)&0x1ff;}
static unsigned futime15(unsigned u){return (u^15)&0x1ff;}
static unsigned futime16(unsigned u){return (u^16)&0x1ff;}
static unsigned futime17(unsigned u){return (u^17)&0x1ff;}
static unsigned futime18(unsigned u){return (u^18)&0x1ff;}
static unsigned futime19(unsigned u){return (u^19)&0x1ff;}
static unsigned futime20(unsigned u){return (u^20)&0x1ff;}
static unsigned futime21(unsigned u){return (u^21)&0x1ff;}
static unsigned futime22(unsigned u){return (u^22)&0x1ff;}
static unsigned futime23(unsigned u){return (u^23)&0x1ff;}
static unsigned futime24(unsigned u){return (u^24)&0x1ff;}
static unsigned futime25(unsigned u){return (u^25)&0x1ff;}
static unsigned futime26(unsigned u){return (u^26)&0x1ff;}
static unsigned futime27(unsigned u){return (u^27)&0x1ff;}
static unsigned futime28(unsigned u){return (u^28)&0x1ff;}
static unsigned futime29(unsigned u){return (u^29)&0x1ff;}
static unsigned futime30(unsigned u){return (u^30)&0x1ff;}
static unsigned futime31(unsigned u){return (u^31)&0x1ff;}
static unsigned futime32(unsigned u){return (u^32)&0x1ff;}
static unsigned futime33(unsigned u){return (u^33)&0x1ff;}
static unsigned futime34(unsigned u){return (u^34)&0x1ff;}
static unsigned futime35(unsigned u){return (u^35)&0x1ff;}
static unsigned futime36(unsigned u){return (u^36)&0x1ff;}
static unsigned futime37(unsigned u){return (u^37)&0x1ff;}
static unsigned futime38(unsigned u){return (u^38)&0x1ff;}
static unsigned futime39(unsigned u){return (u^39)&0x1ff;}
static unsigned futime40(unsigned u){return (u^40)&0x1ff;}
static unsigned futime41(unsigned u){return (u^41)&0x1ff;}
static unsigned futime42(unsigned u){return (u^42)&0x1ff;}
static unsigned futime43(unsigned u){return (u^43)&0x1ff;}
static unsigned futime44(unsigned u){return (u^44)&0x1ff;}
static unsigned futime45(unsigned u){return (u^45)&0x1ff;}
static unsigned futime46(unsigned u){return (u^46)&0x1ff;}
static unsigned futime47(unsigned u){return (u^47)&0x1ff;}
static unsigned futime48(unsigned u){return (u^48)&0x1ff;}
static unsigned futime49(unsigned u){return (u^49)&0x1ff;}
static unsigned futime50(unsigned u){return (u^50)&0x1ff;}
static unsigned futime51(unsigned u){return (u^51)&0x1ff;}
static unsigned futime52(unsigned u){return (u^52)&0x1ff;}
static unsigned futime53(unsigned u){return (u^53)&0x1ff;}
static unsigned futime54(unsigned u){return (u^54)&0x1ff;}
static unsigned futime55(unsigned u){return (u^55)&0x1ff;}
static unsigned futime56(unsigned u){return (u^56)&0x1ff;}
static unsigned futime57(unsigned u){return (u^57)&0x1ff;}
static unsigned futime58(unsigned u){return (u^58)&0x1ff;}
static unsigned futime59(unsigned u){return (u^59)&0x1ff;}
static unsigned futime60(unsigned u){return (u^60)&0x1ff;}
static unsigned futime61(unsigned u){return (u^61)&0x1ff;}
static unsigned futime62(unsigned u){return (u^62)&0x1ff;}
static unsigned futime63(unsigned u){return (u^63)&0x1ff;}
static unsigned futime64(unsigned u){return (u^64)&0x1ff;}
static unsigned futime65(unsigned u){return (u^65)&0x1ff;}
static unsigned futime66(unsigned u){return (u^66)&0x1ff;}
static unsigned futime67(unsigned u){return (u^67)&0x1ff;}
static unsigned futime68(unsigned u){return (u^68)&0x1ff;}
static unsigned futime69(unsigned u){return (u^69)&0x1ff;}
static unsigned futime70(unsigned u){return (u^70)&0x1ff;}
static unsigned futime71(unsigned u){return (u^71)&0x1ff;}
static unsigned futime72(unsigned u){return (u^72)&0x1ff;}
static unsigned futime73(unsigned u){return (u^73)&0x1ff;}
static unsigned futime74(unsigned u){return (u^74)&0x1ff;}
static unsigned futime75(unsigned u){return (u^75)&0x1ff;}
static unsigned futime76(unsigned u){return (u^76)&0x1ff;}
static unsigned futime77(unsigned u){return (u^77)&0x1ff;}
static unsigned futime78(unsigned u){return (u^78)&0x1ff;}
static unsigned futime79(unsigned u){return (u^79)&0x1ff;}
static unsigned futime80(unsigned u){return (u^80)&0x1ff;}
static unsigned futime81(unsigned u){return (u^81)&0x1ff;}
static unsigned futime82(unsigned u){return (u^82)&0x1ff;}
static unsigned futime83(unsigned u){return (u^83)&0x1ff;}
static unsigned futime84(unsigned u){return (u^84)&0x1ff;}
static unsigned futime85(unsigned u){return (u^85)&0x1ff;}
static unsigned futime86(unsigned u){return (u^86)&0x1ff;}
static unsigned futime87(unsigned u){return (u^87)&0x1ff;}
static unsigned futime88(unsigned u){return (u^88)&0x1ff;}
static unsigned futime89(unsigned u){return (u^89)&0x1ff;}
static unsigned futime90(unsigned u){return (u^90)&0x1ff;}
static unsigned futime91(unsigned u){return (u^91)&0x1ff;}
static unsigned futime92(unsigned u){return (u^92)&0x1ff;}
static unsigned futime93(unsigned u){return (u^93)&0x1ff;}
static unsigned futime94(unsigned u){return (u^94)&0x1ff;}
static unsigned futime95(unsigned u){return (u^95)&0x1ff;}
static unsigned futime96(unsigned u){return (u^96)&0x1ff;}
static unsigned futime97(unsigned u){return (u^97)&0x1ff;}
static unsigned futime98(unsigned u){return (u^98)&0x1ff;}
static unsigned futime99(unsigned u){return (u^99)&0x1ff;}
