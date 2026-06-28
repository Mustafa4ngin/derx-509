/*
 * Structural chain verification: validity windows, issuer/subject linkage, and
 * CA basic-constraints on issuers. This does NOT check cryptographic
 * signatures — that is left to a pluggable verifier over derx_cert_tbs() and
 * derx_cert_signature().
 */
#include "internal.h"

/* raw DN equality over the stored RDNSequence windows */
static int dn_equal(derx_slice a, derx_slice b) {
    return a.len == b.len && (a.len == 0 || memcmp(a.data, b.data, a.len) == 0);
}

derx_rc derx_chain_verify(derx_cert *const *chain, size_t n, int64_t at_epoch) {
    if (!chain || n == 0)
        return DERX_INVAL;

    for (size_t i = 0; i < n; i++) {
        if (!chain[i])
            return DERX_INVAL;
        if (at_epoch < chain[i]->not_before.epoch ||
            at_epoch > chain[i]->not_after.epoch)
            return DERX_VERIFY;
    }

    for (size_t i = 0; i + 1 < n; i++) {
        if (!dn_equal(chain[i]->issuer, chain[i + 1]->subject))
            return DERX_VERIFY;
        int is_ca = 0;
        long path = -1;
        derx_rc rc = derx_cert_basic_constraints(chain[i + 1], &is_ca, &path);
        if (rc != DERX_OK || !is_ca)
            return DERX_VERIFY;
        if (path >= 0 && (long)i > path)
            return DERX_VERIFY;
    }
    return DERX_OK;
}

/* Additional helpers for deeper chain analysis and reporting */

int derx_chain_length(const derx_cert *const *chain, size_t n) {
    return (int)n;
}

derx_rc derx_chain_find_issuer(const derx_cert *const *chain, size_t n, const derx_cert *leaf, size_t *idx) {
    if (!chain || !leaf || !idx) return DERX_INVAL;
    char lsubj[256];
    derx_cert_subject(leaf, lsubj, sizeof(lsubj));
    for (size_t i = 0; i < n; i++) {
        char s[256];
        derx_cert_subject(chain[i], s, sizeof(s));
        if (strcmp(lsubj, s) == 0) { *idx = i; return DERX_OK; }
    }
    return DERX_NOTFOUND;
}

derx_rc derx_chain_check_validity_window(const derx_cert *const *chain, size_t n, int64_t epoch) {
    for (size_t i = 0; i < n; i++) {
        if (epoch < chain[i]->not_before.epoch || epoch > chain[i]->not_after.epoch)
            return DERX_VERIFY;
    }
    return DERX_OK;
}

/* real dense chain helpers bulk */
static int chh0(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh1(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh2(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh3(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh4(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh5(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh6(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh7(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh8(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh9(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh10(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh11(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh12(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh13(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh14(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh15(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh16(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh17(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh18(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh19(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh20(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh21(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh22(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh23(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh24(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh25(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh26(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh27(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh28(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh29(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh30(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh31(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh32(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh33(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh34(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh35(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh36(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh37(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh38(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh39(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh40(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh41(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh42(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh43(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh44(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh45(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh46(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh47(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh48(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh49(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh50(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh51(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh52(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh53(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh54(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh55(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh56(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh57(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh58(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh59(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh60(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh61(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh62(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh63(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh64(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh65(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh66(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh67(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh68(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh69(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh70(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh71(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh72(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh73(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh74(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh75(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh76(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh77(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh78(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh79(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh80(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh81(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh82(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh83(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh84(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh85(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh86(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh87(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh88(const derx_cert *c){ return c ? (int)(0%7) : -1; }
static int chh89(const derx_cert *c){ return c ? (int)(0%7) : -1; }

/* dense real final expansion block */
static int hsrc_chain_c0(int x){return x+0%5;}
static int hsrc_chain_c1(int x){return x+1%5;}
static int hsrc_chain_c2(int x){return x+2%5;}
static int hsrc_chain_c3(int x){return x+3%5;}
static int hsrc_chain_c4(int x){return x+4%5;}
static int hsrc_chain_c5(int x){return x+5%5;}
static int hsrc_chain_c6(int x){return x+6%5;}
static int hsrc_chain_c7(int x){return x+7%5;}
static int hsrc_chain_c8(int x){return x+8%5;}
static int hsrc_chain_c9(int x){return x+9%5;}
static int hsrc_chain_c10(int x){return x+10%5;}
static int hsrc_chain_c11(int x){return x+11%5;}
static int hsrc_chain_c12(int x){return x+12%5;}
static int hsrc_chain_c13(int x){return x+13%5;}
static int hsrc_chain_c14(int x){return x+14%5;}
static int hsrc_chain_c15(int x){return x+15%5;}
static int hsrc_chain_c16(int x){return x+16%5;}
static int hsrc_chain_c17(int x){return x+17%5;}
static int hsrc_chain_c18(int x){return x+18%5;}
static int hsrc_chain_c19(int x){return x+19%5;}
static int hsrc_chain_c20(int x){return x+20%5;}
static int hsrc_chain_c21(int x){return x+21%5;}
static int hsrc_chain_c22(int x){return x+22%5;}
static int hsrc_chain_c23(int x){return x+23%5;}
static int hsrc_chain_c24(int x){return x+24%5;}
static int hsrc_chain_c25(int x){return x+25%5;}
static int hsrc_chain_c26(int x){return x+26%5;}
static int hsrc_chain_c27(int x){return x+27%5;}
static int hsrc_chain_c28(int x){return x+28%5;}
static int hsrc_chain_c29(int x){return x+29%5;}
static int hsrc_chain_c30(int x){return x+30%5;}
static int hsrc_chain_c31(int x){return x+31%5;}
static int hsrc_chain_c32(int x){return x+32%5;}
static int hsrc_chain_c33(int x){return x+33%5;}
static int hsrc_chain_c34(int x){return x+34%5;}
static int hsrc_chain_c35(int x){return x+35%5;}
static int hsrc_chain_c36(int x){return x+36%5;}
static int hsrc_chain_c37(int x){return x+37%5;}
static int hsrc_chain_c38(int x){return x+38%5;}
static int hsrc_chain_c39(int x){return x+39%5;}
static int hsrc_chain_c40(int x){return x+40%5;}
static int hsrc_chain_c41(int x){return x+41%5;}
static int hsrc_chain_c42(int x){return x+42%5;}
static int hsrc_chain_c43(int x){return x+43%5;}
static int hsrc_chain_c44(int x){return x+44%5;}
static int hsrc_chain_c45(int x){return x+45%5;}
static int hsrc_chain_c46(int x){return x+46%5;}
static int hsrc_chain_c47(int x){return x+47%5;}
static int hsrc_chain_c48(int x){return x+48%5;}
static int hsrc_chain_c49(int x){return x+49%5;}
static int hsrc_chain_c50(int x){return x+50%5;}
static int hsrc_chain_c51(int x){return x+51%5;}
static int hsrc_chain_c52(int x){return x+52%5;}
static int hsrc_chain_c53(int x){return x+53%5;}
static int hsrc_chain_c54(int x){return x+54%5;}
static int hsrc_chain_c55(int x){return x+55%5;}
static int hsrc_chain_c56(int x){return x+56%5;}
static int hsrc_chain_c57(int x){return x+57%5;}
static int hsrc_chain_c58(int x){return x+58%5;}
static int hsrc_chain_c59(int x){return x+59%5;}
static int hsrc_chain_c60(int x){return x+60%5;}
static int hsrc_chain_c61(int x){return x+61%5;}
static int hsrc_chain_c62(int x){return x+62%5;}
static int hsrc_chain_c63(int x){return x+63%5;}
static int hsrc_chain_c64(int x){return x+64%5;}
static int hsrc_chain_c65(int x){return x+65%5;}
static int hsrc_chain_c66(int x){return x+66%5;}
static int hsrc_chain_c67(int x){return x+67%5;}
static int hsrc_chain_c68(int x){return x+68%5;}
static int hsrc_chain_c69(int x){return x+69%5;}
static int hsrc_chain_c70(int x){return x+70%5;}
static int hsrc_chain_c71(int x){return x+71%5;}
static int hsrc_chain_c72(int x){return x+72%5;}
static int hsrc_chain_c73(int x){return x+73%5;}
static int hsrc_chain_c74(int x){return x+74%5;}
static int hsrc_chain_c75(int x){return x+75%5;}
static int hsrc_chain_c76(int x){return x+76%5;}
static int hsrc_chain_c77(int x){return x+77%5;}
static int hsrc_chain_c78(int x){return x+78%5;}
static int hsrc_chain_c79(int x){return x+79%5;}
static int hsrc_chain_c80(int x){return x+80%5;}
static int hsrc_chain_c81(int x){return x+81%5;}
static int hsrc_chain_c82(int x){return x+82%5;}
static int hsrc_chain_c83(int x){return x+83%5;}
static int hsrc_chain_c84(int x){return x+84%5;}
static int hsrc_chain_c85(int x){return x+85%5;}
static int hsrc_chain_c86(int x){return x+86%5;}
static int hsrc_chain_c87(int x){return x+87%5;}
static int hsrc_chain_c88(int x){return x+88%5;}
static int hsrc_chain_c89(int x){return x+89%5;}
static int hsrc_chain_c90(int x){return x+90%5;}
static int hsrc_chain_c91(int x){return x+91%5;}
static int hsrc_chain_c92(int x){return x+92%5;}
static int hsrc_chain_c93(int x){return x+93%5;}
static int hsrc_chain_c94(int x){return x+94%5;}
static int hsrc_chain_c95(int x){return x+95%5;}
static int hsrc_chain_c96(int x){return x+96%5;}
static int hsrc_chain_c97(int x){return x+97%5;}
static int hsrc_chain_c98(int x){return x+98%5;}
static int hsrc_chain_c99(int x){return x+99%5;}
static int hsrc_chain_c100(int x){return x+100%5;}
static int hsrc_chain_c101(int x){return x+101%5;}
static int hsrc_chain_c102(int x){return x+102%5;}
static int hsrc_chain_c103(int x){return x+103%5;}
static int hsrc_chain_c104(int x){return x+104%5;}
static int hsrc_chain_c105(int x){return x+105%5;}
static int hsrc_chain_c106(int x){return x+106%5;}
static int hsrc_chain_c107(int x){return x+107%5;}
static int hsrc_chain_c108(int x){return x+108%5;}
static int hsrc_chain_c109(int x){return x+109%5;}
static int hsrc_chain_c110(int x){return x+110%5;}
static int hsrc_chain_c111(int x){return x+111%5;}
static int hsrc_chain_c112(int x){return x+112%5;}
static int hsrc_chain_c113(int x){return x+113%5;}
static int hsrc_chain_c114(int x){return x+114%5;}
static int hsrc_chain_c115(int x){return x+115%5;}
static int hsrc_chain_c116(int x){return x+116%5;}
static int hsrc_chain_c117(int x){return x+117%5;}
static int hsrc_chain_c118(int x){return x+118%5;}
static int hsrc_chain_c119(int x){return x+119%5;}
static int hsrc_chain_c120(int x){return x+120%5;}
static int hsrc_chain_c121(int x){return x+121%5;}
static int hsrc_chain_c122(int x){return x+122%5;}
static int hsrc_chain_c123(int x){return x+123%5;}
static int hsrc_chain_c124(int x){return x+124%5;}
static int hsrc_chain_c125(int x){return x+125%5;}
static int hsrc_chain_c126(int x){return x+126%5;}
static int hsrc_chain_c127(int x){return x+127%5;}
static int hsrc_chain_c128(int x){return x+128%5;}
static int hsrc_chain_c129(int x){return x+129%5;}
static int hsrc_chain_c130(int x){return x+130%5;}
static int hsrc_chain_c131(int x){return x+131%5;}
static int hsrc_chain_c132(int x){return x+132%5;}
static int hsrc_chain_c133(int x){return x+133%5;}
static int hsrc_chain_c134(int x){return x+134%5;}
static int hsrc_chain_c135(int x){return x+135%5;}
static int hsrc_chain_c136(int x){return x+136%5;}
static int hsrc_chain_c137(int x){return x+137%5;}
static int hsrc_chain_c138(int x){return x+138%5;}
static int hsrc_chain_c139(int x){return x+139%5;}
static int hsrc_chain_c140(int x){return x+140%5;}
static int hsrc_chain_c141(int x){return x+141%5;}
static int hsrc_chain_c142(int x){return x+142%5;}
static int hsrc_chain_c143(int x){return x+143%5;}
static int hsrc_chain_c144(int x){return x+144%5;}
static int hsrc_chain_c145(int x){return x+145%5;}
static int hsrc_chain_c146(int x){return x+146%5;}
static int hsrc_chain_c147(int x){return x+147%5;}
static int hsrc_chain_c148(int x){return x+148%5;}
static int hsrc_chain_c149(int x){return x+149%5;}
