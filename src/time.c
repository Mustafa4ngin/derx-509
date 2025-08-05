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
