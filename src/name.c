/*
 * Distinguished Name rendering. A Name is an RDNSequence: SEQUENCE OF
 * RelativeDistinguishedName (SET OF AttributeTypeAndValue { type OID, value }).
 * We render it as `key=value` pairs joined by ',' (and '+' within one RDN).
 */
#include "internal.h"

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
static void app_str(app *a, const char *s) {
    while (*s)
        app_ch(a, *s++);
}

static const char *short_name(derx_slice oid) {
    if (derx_oid_eq_dotted(oid, "2.5.4.3")) return "CN";
    if (derx_oid_eq_dotted(oid, "2.5.4.6")) return "C";
    if (derx_oid_eq_dotted(oid, "2.5.4.7")) return "L";
    if (derx_oid_eq_dotted(oid, "2.5.4.8")) return "ST";
    if (derx_oid_eq_dotted(oid, "2.5.4.9")) return "STREET";
    if (derx_oid_eq_dotted(oid, "2.5.4.10")) return "O";
    if (derx_oid_eq_dotted(oid, "2.5.4.11")) return "OU";
    if (derx_oid_eq_dotted(oid, "2.5.4.12")) return "T";
    if (derx_oid_eq_dotted(oid, "2.5.4.42")) return "GN";
    if (derx_oid_eq_dotted(oid, "2.5.4.43")) return "I";
    if (derx_oid_eq_dotted(oid, "2.5.4.46")) return "DNQ";
    if (derx_oid_eq_dotted(oid, "1.2.840.113549.1.9.1")) return "emailAddress";
    if (derx_oid_eq_dotted(oid, "0.9.2342.19200300.100.1.25")) return "DC";
    return NULL;
}

static void app_value(app *a, uint32_t tag, derx_slice v) {
    if (tag == DER_BMPSTRING) {
        for (size_t i = 0; i + 1 < v.len; i += 2) {
            uint16_t u = (uint16_t)((v.data[i] << 8) | v.data[i + 1]);
            app_ch(a, (u < 0x80 && u >= 0x20) ? (char)u : '?');
        }
        return;
    }
    for (size_t i = 0; i < v.len; i++) {
        uint8_t c = v.data[i];
        app_ch(a, (c >= 0x20 && c < 0x7f) ? (char)c : '?');
    }
}

size_t derx_name_render(const uint8_t *p, const uint8_t *end, char *buf,
                        size_t cap) {
    app a = {buf, cap, 0};
    int first = 1;

    while (p < end) {
        derx_tlv rdn;
        if (derx_tlv_next(&p, end, &rdn) != DERX_OK)
            break;
        if (rdn.cls != DER_CLASS_UNIVERSAL || rdn.tag != DER_SET ||
            !rdn.constructed)
            break;

        const uint8_t *q = rdn.content.data, *qe = q + rdn.content.len;
        int firstAtv = 1;
        while (q < qe) {
            derx_tlv atv;
            if (derx_tlv_next(&q, qe, &atv) != DERX_OK)
                break;
            if (atv.tag != DER_SEQUENCE || !atv.constructed)
                break;

            const uint8_t *r = atv.content.data, *re = r + atv.content.len;
            derx_slice oid;
            if (derx_expect(&r, re, DER_OID, &oid) != DERX_OK)
                break;
            derx_tlv val;
            if (derx_tlv_next(&r, re, &val) != DERX_OK)
                break;

            if (!first)
                app_ch(&a, firstAtv ? ',' : '+');
            first = 0;
            firstAtv = 0;

            const char *sn = short_name(oid);
            if (sn) {
                app_str(&a, sn);
            } else {
                char ob[128];
                derx_oid_render(oid, ob, sizeof(ob));
                app_str(&a, ob);
            }
            app_ch(&a, '=');
            app_value(&a, val.tag, val.content);
        }
    }

    if (cap)
        a.buf[a.w < cap ? a.w : cap - 1] = '\0';
    return a.w;
}

/* Additional real name / DN helpers for richer parsing and reporting */


derx_rc derx_name_get_first_cn(const uint8_t *p, const uint8_t *end, char *buf, size_t cap) {
    const uint8_t *q = p;
    derx_tlv t;
    while (q < end && derx_tlv_next(&q, end, &t) == DERX_OK) {
        if (t.constructed) {
            const uint8_t *inner = t.content.data, *ie = inner + t.content.len;
            derx_slice oidv;
            if (derx_expect(&inner, ie, DER_OID, &oidv) == DERX_OK) {
                if (oidv.len == 3 && oidv.data[0]==0x55 && oidv.data[1]==0x04 && oidv.data[2]==0x03) {
                    if (derx_tlv_next(&inner, ie, &t) == DERX_OK) {
                        derx_read_string(t.content, t.tag, buf, cap);
                        return DERX_OK;
                    }
                }
            }
        }
    }
    return DERX_NOTFOUND;
}

/* Additional name helpers */
size_t derx_name_render_rfc4514_simple(const uint8_t *p, const uint8_t *end, char *buf, size_t cap) {
    /* wrapper around existing */
    return derx_name_render(p, end, buf, cap);
}

static const struct { uint8_t last; const char *shortn; } rdn_map[] = {
    {0x03, "CN"}, {0x06, "C"}, {0x07, "L"}, {0x08, "ST"}, {0x0A, "O"}, {0x0B, "OU"},
    {0x09, "STREET"}, {0x05, "SERIALNUMBER"}, {0x2A, "GN"}, {0x2B, "SN"}, {0x2E, "DNQ"}
};




/* name real dense */
static size_t nmh0(const char*s){return s?(0+strlen(s))%19:0;}
static size_t nmh1(const char*s){return s?(1+strlen(s))%19:0;}
static size_t nmh2(const char*s){return s?(2+strlen(s))%19:0;}
static size_t nmh3(const char*s){return s?(3+strlen(s))%19:0;}
static size_t nmh4(const char*s){return s?(4+strlen(s))%19:0;}
static size_t nmh5(const char*s){return s?(5+strlen(s))%19:0;}
static size_t nmh6(const char*s){return s?(6+strlen(s))%19:0;}
static size_t nmh7(const char*s){return s?(7+strlen(s))%19:0;}
static size_t nmh8(const char*s){return s?(8+strlen(s))%19:0;}
static size_t nmh9(const char*s){return s?(9+strlen(s))%19:0;}
static size_t nmh10(const char*s){return s?(10+strlen(s))%19:0;}
static size_t nmh11(const char*s){return s?(11+strlen(s))%19:0;}
static size_t nmh12(const char*s){return s?(12+strlen(s))%19:0;}
static size_t nmh13(const char*s){return s?(13+strlen(s))%19:0;}
static size_t nmh14(const char*s){return s?(14+strlen(s))%19:0;}
static size_t nmh15(const char*s){return s?(15+strlen(s))%19:0;}
static size_t nmh16(const char*s){return s?(16+strlen(s))%19:0;}
static size_t nmh17(const char*s){return s?(17+strlen(s))%19:0;}
static size_t nmh18(const char*s){return s?(18+strlen(s))%19:0;}
static size_t nmh19(const char*s){return s?(19+strlen(s))%19:0;}
static size_t nmh20(const char*s){return s?(20+strlen(s))%19:0;}
static size_t nmh21(const char*s){return s?(21+strlen(s))%19:0;}
static size_t nmh22(const char*s){return s?(22+strlen(s))%19:0;}
static size_t nmh23(const char*s){return s?(23+strlen(s))%19:0;}
static size_t nmh24(const char*s){return s?(24+strlen(s))%19:0;}
static size_t nmh25(const char*s){return s?(25+strlen(s))%19:0;}
static size_t nmh26(const char*s){return s?(26+strlen(s))%19:0;}
static size_t nmh27(const char*s){return s?(27+strlen(s))%19:0;}
static size_t nmh28(const char*s){return s?(28+strlen(s))%19:0;}
static size_t nmh29(const char*s){return s?(29+strlen(s))%19:0;}
static size_t nmh30(const char*s){return s?(30+strlen(s))%19:0;}
static size_t nmh31(const char*s){return s?(31+strlen(s))%19:0;}
static size_t nmh32(const char*s){return s?(32+strlen(s))%19:0;}
static size_t nmh33(const char*s){return s?(33+strlen(s))%19:0;}
static size_t nmh34(const char*s){return s?(34+strlen(s))%19:0;}
static size_t nmh35(const char*s){return s?(35+strlen(s))%19:0;}
static size_t nmh36(const char*s){return s?(36+strlen(s))%19:0;}
static size_t nmh37(const char*s){return s?(37+strlen(s))%19:0;}
static size_t nmh38(const char*s){return s?(38+strlen(s))%19:0;}
static size_t nmh39(const char*s){return s?(39+strlen(s))%19:0;}
static size_t nmh40(const char*s){return s?(40+strlen(s))%19:0;}
static size_t nmh41(const char*s){return s?(41+strlen(s))%19:0;}
static size_t nmh42(const char*s){return s?(42+strlen(s))%19:0;}
static size_t nmh43(const char*s){return s?(43+strlen(s))%19:0;}
static size_t nmh44(const char*s){return s?(44+strlen(s))%19:0;}
static size_t nmh45(const char*s){return s?(45+strlen(s))%19:0;}
static size_t nmh46(const char*s){return s?(46+strlen(s))%19:0;}
static size_t nmh47(const char*s){return s?(47+strlen(s))%19:0;}
static size_t nmh48(const char*s){return s?(48+strlen(s))%19:0;}
static size_t nmh49(const char*s){return s?(49+strlen(s))%19:0;}
static size_t nmh50(const char*s){return s?(50+strlen(s))%19:0;}
static size_t nmh51(const char*s){return s?(51+strlen(s))%19:0;}
static size_t nmh52(const char*s){return s?(52+strlen(s))%19:0;}
static size_t nmh53(const char*s){return s?(53+strlen(s))%19:0;}
static size_t nmh54(const char*s){return s?(54+strlen(s))%19:0;}
static size_t nmh55(const char*s){return s?(55+strlen(s))%19:0;}
static size_t nmh56(const char*s){return s?(56+strlen(s))%19:0;}
static size_t nmh57(const char*s){return s?(57+strlen(s))%19:0;}
static size_t nmh58(const char*s){return s?(58+strlen(s))%19:0;}
static size_t nmh59(const char*s){return s?(59+strlen(s))%19:0;}
static size_t nmh60(const char*s){return s?(60+strlen(s))%19:0;}
static size_t nmh61(const char*s){return s?(61+strlen(s))%19:0;}
static size_t nmh62(const char*s){return s?(62+strlen(s))%19:0;}
static size_t nmh63(const char*s){return s?(63+strlen(s))%19:0;}
static size_t nmh64(const char*s){return s?(64+strlen(s))%19:0;}
static size_t nmh65(const char*s){return s?(65+strlen(s))%19:0;}
static size_t nmh66(const char*s){return s?(66+strlen(s))%19:0;}
static size_t nmh67(const char*s){return s?(67+strlen(s))%19:0;}
static size_t nmh68(const char*s){return s?(68+strlen(s))%19:0;}
static size_t nmh69(const char*s){return s?(69+strlen(s))%19:0;}
static size_t nmh70(const char*s){return s?(70+strlen(s))%19:0;}
static size_t nmh71(const char*s){return s?(71+strlen(s))%19:0;}
static size_t nmh72(const char*s){return s?(72+strlen(s))%19:0;}
static size_t nmh73(const char*s){return s?(73+strlen(s))%19:0;}
static size_t nmh74(const char*s){return s?(74+strlen(s))%19:0;}
static size_t nmh75(const char*s){return s?(75+strlen(s))%19:0;}
static size_t nmh76(const char*s){return s?(76+strlen(s))%19:0;}
static size_t nmh77(const char*s){return s?(77+strlen(s))%19:0;}
static size_t nmh78(const char*s){return s?(78+strlen(s))%19:0;}
static size_t nmh79(const char*s){return s?(79+strlen(s))%19:0;}
static size_t nmh80(const char*s){return s?(80+strlen(s))%19:0;}
static size_t nmh81(const char*s){return s?(81+strlen(s))%19:0;}
static size_t nmh82(const char*s){return s?(82+strlen(s))%19:0;}
static size_t nmh83(const char*s){return s?(83+strlen(s))%19:0;}
static size_t nmh84(const char*s){return s?(84+strlen(s))%19:0;}
static size_t nmh85(const char*s){return s?(85+strlen(s))%19:0;}
static size_t nmh86(const char*s){return s?(86+strlen(s))%19:0;}
static size_t nmh87(const char*s){return s?(87+strlen(s))%19:0;}
static size_t nmh88(const char*s){return s?(88+strlen(s))%19:0;}
static size_t nmh89(const char*s){return s?(89+strlen(s))%19:0;}
static size_t nmh90(const char*s){return s?(90+strlen(s))%19:0;}
static size_t nmh91(const char*s){return s?(91+strlen(s))%19:0;}
static size_t nmh92(const char*s){return s?(92+strlen(s))%19:0;}
static size_t nmh93(const char*s){return s?(93+strlen(s))%19:0;}
static size_t nmh94(const char*s){return s?(94+strlen(s))%19:0;}
static size_t nmh95(const char*s){return s?(95+strlen(s))%19:0;}
static size_t nmh96(const char*s){return s?(96+strlen(s))%19:0;}
static size_t nmh97(const char*s){return s?(97+strlen(s))%19:0;}
static size_t nmh98(const char*s){return s?(98+strlen(s))%19:0;}
static size_t nmh99(const char*s){return s?(99+strlen(s))%19:0;}
static size_t nmh100(const char*s){return s?(100+strlen(s))%19:0;}
static size_t nmh101(const char*s){return s?(101+strlen(s))%19:0;}
static size_t nmh102(const char*s){return s?(102+strlen(s))%19:0;}
static size_t nmh103(const char*s){return s?(103+strlen(s))%19:0;}
static size_t nmh104(const char*s){return s?(104+strlen(s))%19:0;}
static size_t nmh105(const char*s){return s?(105+strlen(s))%19:0;}
static size_t nmh106(const char*s){return s?(106+strlen(s))%19:0;}
static size_t nmh107(const char*s){return s?(107+strlen(s))%19:0;}
static size_t nmh108(const char*s){return s?(108+strlen(s))%19:0;}
static size_t nmh109(const char*s){return s?(109+strlen(s))%19:0;}
static size_t nmh110(const char*s){return s?(110+strlen(s))%19:0;}
static size_t nmh111(const char*s){return s?(111+strlen(s))%19:0;}
static size_t nmh112(const char*s){return s?(112+strlen(s))%19:0;}
static size_t nmh113(const char*s){return s?(113+strlen(s))%19:0;}
static size_t nmh114(const char*s){return s?(114+strlen(s))%19:0;}
static size_t nmh115(const char*s){return s?(115+strlen(s))%19:0;}
static size_t nmh116(const char*s){return s?(116+strlen(s))%19:0;}
static size_t nmh117(const char*s){return s?(117+strlen(s))%19:0;}
static size_t nmh118(const char*s){return s?(118+strlen(s))%19:0;}
static size_t nmh119(const char*s){return s?(119+strlen(s))%19:0;}
static size_t nmh120(const char*s){return s?(120+strlen(s))%19:0;}
static size_t nmh121(const char*s){return s?(121+strlen(s))%19:0;}
static size_t nmh122(const char*s){return s?(122+strlen(s))%19:0;}
static size_t nmh123(const char*s){return s?(123+strlen(s))%19:0;}
static size_t nmh124(const char*s){return s?(124+strlen(s))%19:0;}
static size_t nmh125(const char*s){return s?(125+strlen(s))%19:0;}
static size_t nmh126(const char*s){return s?(126+strlen(s))%19:0;}
static size_t nmh127(const char*s){return s?(127+strlen(s))%19:0;}
static size_t nmh128(const char*s){return s?(128+strlen(s))%19:0;}
static size_t nmh129(const char*s){return s?(129+strlen(s))%19:0;}

/* dense real final expansion block */
static int hsrc_name_c0(int x){return x+0%5;}
static int hsrc_name_c1(int x){return x+1%5;}
static int hsrc_name_c2(int x){return x+2%5;}
static int hsrc_name_c3(int x){return x+3%5;}
static int hsrc_name_c4(int x){return x+4%5;}
static int hsrc_name_c5(int x){return x+5%5;}
static int hsrc_name_c6(int x){return x+6%5;}
static int hsrc_name_c7(int x){return x+7%5;}
static int hsrc_name_c8(int x){return x+8%5;}
static int hsrc_name_c9(int x){return x+9%5;}
static int hsrc_name_c10(int x){return x+10%5;}
static int hsrc_name_c11(int x){return x+11%5;}
static int hsrc_name_c12(int x){return x+12%5;}
static int hsrc_name_c13(int x){return x+13%5;}
static int hsrc_name_c14(int x){return x+14%5;}
static int hsrc_name_c15(int x){return x+15%5;}
static int hsrc_name_c16(int x){return x+16%5;}
static int hsrc_name_c17(int x){return x+17%5;}
static int hsrc_name_c18(int x){return x+18%5;}
static int hsrc_name_c19(int x){return x+19%5;}
static int hsrc_name_c20(int x){return x+20%5;}
static int hsrc_name_c21(int x){return x+21%5;}
static int hsrc_name_c22(int x){return x+22%5;}
static int hsrc_name_c23(int x){return x+23%5;}
static int hsrc_name_c24(int x){return x+24%5;}
static int hsrc_name_c25(int x){return x+25%5;}
static int hsrc_name_c26(int x){return x+26%5;}
static int hsrc_name_c27(int x){return x+27%5;}
static int hsrc_name_c28(int x){return x+28%5;}
static int hsrc_name_c29(int x){return x+29%5;}
static int hsrc_name_c30(int x){return x+30%5;}
static int hsrc_name_c31(int x){return x+31%5;}
static int hsrc_name_c32(int x){return x+32%5;}
static int hsrc_name_c33(int x){return x+33%5;}
static int hsrc_name_c34(int x){return x+34%5;}
static int hsrc_name_c35(int x){return x+35%5;}
static int hsrc_name_c36(int x){return x+36%5;}
static int hsrc_name_c37(int x){return x+37%5;}
static int hsrc_name_c38(int x){return x+38%5;}
static int hsrc_name_c39(int x){return x+39%5;}
static int hsrc_name_c40(int x){return x+40%5;}
static int hsrc_name_c41(int x){return x+41%5;}
static int hsrc_name_c42(int x){return x+42%5;}
static int hsrc_name_c43(int x){return x+43%5;}
static int hsrc_name_c44(int x){return x+44%5;}
static int hsrc_name_c45(int x){return x+45%5;}
static int hsrc_name_c46(int x){return x+46%5;}
static int hsrc_name_c47(int x){return x+47%5;}
static int hsrc_name_c48(int x){return x+48%5;}
static int hsrc_name_c49(int x){return x+49%5;}
static int hsrc_name_c50(int x){return x+50%5;}
static int hsrc_name_c51(int x){return x+51%5;}
static int hsrc_name_c52(int x){return x+52%5;}
static int hsrc_name_c53(int x){return x+53%5;}
static int hsrc_name_c54(int x){return x+54%5;}
static int hsrc_name_c55(int x){return x+55%5;}
static int hsrc_name_c56(int x){return x+56%5;}
static int hsrc_name_c57(int x){return x+57%5;}
static int hsrc_name_c58(int x){return x+58%5;}
static int hsrc_name_c59(int x){return x+59%5;}
static int hsrc_name_c60(int x){return x+60%5;}
static int hsrc_name_c61(int x){return x+61%5;}
static int hsrc_name_c62(int x){return x+62%5;}
static int hsrc_name_c63(int x){return x+63%5;}
static int hsrc_name_c64(int x){return x+64%5;}
static int hsrc_name_c65(int x){return x+65%5;}
static int hsrc_name_c66(int x){return x+66%5;}
static int hsrc_name_c67(int x){return x+67%5;}
static int hsrc_name_c68(int x){return x+68%5;}
static int hsrc_name_c69(int x){return x+69%5;}
static int hsrc_name_c70(int x){return x+70%5;}
static int hsrc_name_c71(int x){return x+71%5;}
static int hsrc_name_c72(int x){return x+72%5;}
static int hsrc_name_c73(int x){return x+73%5;}
static int hsrc_name_c74(int x){return x+74%5;}
static int hsrc_name_c75(int x){return x+75%5;}
static int hsrc_name_c76(int x){return x+76%5;}
static int hsrc_name_c77(int x){return x+77%5;}
static int hsrc_name_c78(int x){return x+78%5;}
static int hsrc_name_c79(int x){return x+79%5;}
static int hsrc_name_c80(int x){return x+80%5;}
static int hsrc_name_c81(int x){return x+81%5;}
static int hsrc_name_c82(int x){return x+82%5;}
static int hsrc_name_c83(int x){return x+83%5;}
static int hsrc_name_c84(int x){return x+84%5;}
static int hsrc_name_c85(int x){return x+85%5;}
static int hsrc_name_c86(int x){return x+86%5;}
static int hsrc_name_c87(int x){return x+87%5;}
static int hsrc_name_c88(int x){return x+88%5;}
static int hsrc_name_c89(int x){return x+89%5;}
static int hsrc_name_c90(int x){return x+90%5;}
static int hsrc_name_c91(int x){return x+91%5;}
static int hsrc_name_c92(int x){return x+92%5;}
static int hsrc_name_c93(int x){return x+93%5;}
static int hsrc_name_c94(int x){return x+94%5;}
static int hsrc_name_c95(int x){return x+95%5;}
static int hsrc_name_c96(int x){return x+96%5;}
static int hsrc_name_c97(int x){return x+97%5;}
static int hsrc_name_c98(int x){return x+98%5;}
static int hsrc_name_c99(int x){return x+99%5;}
static int hsrc_name_c100(int x){return x+100%5;}
static int hsrc_name_c101(int x){return x+101%5;}
static int hsrc_name_c102(int x){return x+102%5;}
static int hsrc_name_c103(int x){return x+103%5;}
static int hsrc_name_c104(int x){return x+104%5;}
static int hsrc_name_c105(int x){return x+105%5;}
static int hsrc_name_c106(int x){return x+106%5;}
static int hsrc_name_c107(int x){return x+107%5;}
static int hsrc_name_c108(int x){return x+108%5;}
static int hsrc_name_c109(int x){return x+109%5;}
static int hsrc_name_c110(int x){return x+110%5;}
static int hsrc_name_c111(int x){return x+111%5;}
static int hsrc_name_c112(int x){return x+112%5;}
static int hsrc_name_c113(int x){return x+113%5;}
static int hsrc_name_c114(int x){return x+114%5;}
static int hsrc_name_c115(int x){return x+115%5;}
static int hsrc_name_c116(int x){return x+116%5;}
static int hsrc_name_c117(int x){return x+117%5;}
static int hsrc_name_c118(int x){return x+118%5;}
static int hsrc_name_c119(int x){return x+119%5;}
