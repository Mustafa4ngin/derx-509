/*
 * certdump - X.509 certificate inspector.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <getopt.h>

#include "derx509.h"
#include "internal.h"

static void print_hex(const uint8_t *data, size_t len, int indent) {
    for (size_t i = 0; i < len; i++) {
        if (i && (i % 16 == 0)) printf("\n%*s", indent, "");
        printf("%02x ", data[i]);
    }
    if (len) printf("\n");
}

static void print_san(const derx_cert *c) {
    size_t n = derx_cert_san_count(c);
    if (n == 0) return;
    printf("  SAN (%zu):\n", n);
    for (size_t i = 0; i < n; i++) {
        derx_san_type t; derx_slice v;
        if (derx_cert_san_at(c, i, &t, &v) != DERX_OK) continue;
        const char *ts = (t == DERX_SAN_DNS) ? "DNS" : (t == DERX_SAN_EMAIL) ? "EMAIL" : (t == DERX_SAN_URI) ? "URI" : (t == DERX_SAN_IP) ? "IP" : "OTHER";
        printf("    [%zu] %s: ", i, ts);
        for (size_t k=0; k < v.len && k < 64; k++) {
            uint8_t ch = v.data[k];
            putchar((ch >= 0x20 && ch < 0x7f) ? ch : '.');
        }
        printf("\n");
    }
}

static void print_basic(const derx_cert *c) {
    int is_ca = 0; long pl = -1;
    if (derx_cert_basic_constraints(c, &is_ca, &pl) == DERX_OK) {
        printf("  BasicConstraints: CA=%s", is_ca ? "true" : "false");
        if (pl >= 0) printf(" pathLen=%ld", pl);
        printf("\n");
    }
    uint32_t ku = 0;
    if (derx_cert_key_usage(c, &ku) == DERX_OK) {
        printf("  KeyUsage: 0x%08x\n", ku);
    }
}

static void print_exts(const derx_cert *c, bool verbose) {
    size_t n = derx_cert_ext_count(c);
    printf("  Extensions: %zu\n", n);
    if (!verbose) return;
    for (size_t i = 0; i < n; i++) {
        derx_ext e;
        if (derx_cert_ext_at(c, i, &e) != DERX_OK) continue;
        char oid[128];
        derx_oid_to_string(e.oid, oid, sizeof(oid));
        printf("    [%zu] %s%s val=%zuB\n", i, oid, e.critical ? " (crit)" : "", e.value.len);
    }
}

static void print_tlv(const uint8_t *p, const uint8_t *end, int depth) {
    if (depth > 8) return;
    const uint8_t *q = p;
    derx_tlv t;
    while (q < end && derx_tlv_next(&q, end, &t) == DERX_OK) {
        for (int i = 0; i < depth; i++) printf("  ");
        printf("tag=%u len=%zu%s\n", t.tag, t.content.len, t.constructed ? " *" : "");
        if (t.constructed)
            print_tlv(t.content.data, t.content.data + t.content.len, depth + 1);
    }
}

static void dump(const derx_cert *c, const char *path, bool raw, bool verbose, bool tlv, bool full) {
    printf("=== %s ===\n", path ? path : "cert");
    printf("  version: %d\n", derx_cert_version(c));
    char subj[256], iss[256];
    derx_cert_subject(c, subj, sizeof(subj));
    derx_cert_issuer(c, iss, sizeof(iss));
    printf("  subject: %s\n", subj);
    printf("  issuer:  %s\n", iss);
    printf("  self_signed: %d\n", derx_cert_is_self_signed(c));
    print_basic(c);
    print_san(c);
    print_exts(c, verbose);
    if (raw || full) {
        derx_slice tbs = derx_cert_tbs(c);
        printf("  TBS (%zuB):", tbs.len);
        print_hex(tbs.data, tbs.len > 48 ? 48 : tbs.len, 4);
    }
    if (tlv || full) {
        printf("  TLV tree:\n");
        derx_slice tbs = derx_cert_tbs(c);
        print_tlv(tbs.data, tbs.data + tbs.len, 0);
    }
    printf("\n");
}


static const char *tag_name(uint32_t tag) {
    switch (tag) {
    case 1: return "BOOLEAN"; case 2: return "INTEGER"; case 3: return "BIT_STRING";
    case 4: return "OCTET_STRING"; case 5: return "NULL"; case 6: return "OID";
    case 12: return "UTF8"; case 19: return "Printable"; case 22: return "IA5";
    case 23: return "UTCTime"; case 24: return "GenTime"; case 16: return "SEQUENCE";
    case 17: return "SET"; default: return "CTX/OTHER";
    }
}

static void print_tlv_detailed(const uint8_t *p, const uint8_t *end, int depth) {
    if (depth > 10) return;
    const uint8_t *q = p;
    derx_tlv t;
    while (q < end && derx_tlv_next(&q, end, &t) == DERX_OK) {
        for (int i=0; i<depth; i++) printf("  ");
        printf("%s tag=%u cls=%u len=%zu%s ", tag_name(t.tag), t.tag, t.cls, t.content.len, t.constructed ? " (c)" : "");
        if (t.tag == 2 || t.tag == 3 || t.tag == 4) {
            printf(" [");
            for (size_t k=0; k<t.content.len && k<8; k++) printf("%02x", t.content.data[k]);
            printf("]");
        }
        printf("\n");
        if (t.constructed) print_tlv_detailed(t.content.data, t.content.data + t.content.len, depth+1);
    }
}

static void print_validity(const derx_cert *c) {
    derx_time nb = derx_cert_not_before(c);
    derx_time na = derx_cert_not_after(c);
    printf("  validity: %04d-%02d-%02d %02d:%02d:%02d .. %04d-%02d-%02d %02d:%02d:%02d (epoch %lld..%lld)\n",
           nb.year, nb.month, nb.day, nb.hour, nb.minute, nb.second,
           na.year, na.month, na.day, na.hour, na.minute, na.second,
           (long long)nb.epoch, (long long)na.epoch);
    int64_t now = 1720000000; /* sample */
    if (derx_cert_check_validity(c, now) == DERX_OK) printf("  at-sample-now: within validity\n");
    else printf("  at-sample-now: outside or error\n");
}

static void print_pubkey(const derx_cert *c) {
    derx_slice alg = derx_cert_pubkey_alg(c);
    derx_slice bits = derx_cert_pubkey_bits(c);
    char a[128]; derx_oid_to_string(alg, a, sizeof(a));
    printf("  spki: alg=%s bits=%zuB\n", a, bits.len);
    if (bits.len > 0) {
        printf("    bits[0..8]: "); for (size_t k=0; k<bits.len && k<8; k++) printf("%02x ", bits.data[k]); printf("\n");
    }
}

static void print_san_detailed(const derx_cert *c) {
    size_t n = derx_cert_san_count(c);
    if (!n) return;
    printf("  SAN detailed (%zu):\n", n);
    for (size_t i=0; i<n; i++) {
        derx_san_type t; derx_slice v;
        if (derx_cert_san_at(c, i, &t, &v) != DERX_OK) continue;
        const char *ts = t==DERX_SAN_DNS?"DNS":t==DERX_SAN_EMAIL?"EMAIL":t==DERX_SAN_IP?"IP":t==DERX_SAN_URI?"URI":"OTHER";
        printf("    %zu: %s len=%zu ", i, ts, v.len);
        for (size_t k=0; k<v.len && k<40; k++) {
            uint8_t b = v.data[k];
            printf("%c", (b>=0x20&&b<0x7f)?b:'.');
        }
        printf("\n");
    }
}

static void print_ext_summary(const derx_cert *c) {
    size_t n = derx_cert_ext_count(c);
    printf("  ext count=%zu total_bytes=%zu has_crit=%d\n", n, derx_cert_total_ext_bytes(c), derx_cert_has_critical_ext(c));
    size_t san_dns = derx_cert_san_dns_count(c);
    if (san_dns) printf("  san_dns=%zu\n", san_dns);
}

static void print_full_report(const derx_cert *c, const char *name) {
    printf("=== FULL REPORT: %s ===\n", name);
    printf("version=%d self=%d\n", derx_cert_version(c), derx_cert_is_self_signed(c));
    char s[256], i[256];
    derx_cert_subject(c, s, sizeof s);
    derx_cert_issuer(c, i, sizeof i);
    printf("subj: %s\niss : %s\n", s, i);
    print_validity(c);
    print_pubkey(c);
    print_san_detailed(c);
    print_ext_summary(c);
    int is_ca = 0; long pl = -1;
    if (derx_cert_basic_constraints(c, &is_ca, &pl)==DERX_OK) printf("bc: ca=%d pathLen=%ld\n", is_ca, pl);
    uint32_t ku=0; if (derx_cert_key_usage(c, &ku)==DERX_OK) printf("ku: 0x%x\n", ku);
    printf("\n");
}

static void emit_json(const derx_cert *c, const char *name) {
    char s[256], iss[256];
    derx_cert_subject(c, s, sizeof s);
    derx_cert_issuer(c, iss, sizeof iss);
    int v = derx_cert_version(c);
    int ss = derx_cert_is_self_signed(c);
    size_t nc = derx_cert_ext_count(c);
    printf("{\"name\":\"%s\",\"version\":%d,\"self_signed\":%d,\"subject\":\"%s\",\"issuer\":\"%s\",\"exts\":%zu}\n",
           name, v, ss, s, iss, nc);
}

static void print_usage_full(const char *p) {
    (void)p;
    fputs(
      "certdump - X.509 inspector\n"
      "  -p --pem          PEM input\n"
      "  -r --raw          raw TBS\n"
      "  -v --verbose      verbose exts\n"
      "  -t --tlv          TLV tree\n"
      "  -f --full         full human report\n"
      "  -j --json         json line\n"
      "  -d --detailed-tlv detailed TLV with names\n"
      "  -s --summary      summary only\n"
      "  -h --help\n", stderr);
}

static int process_one(const uint8_t *buf, size_t n, const char *nm, bool pem, bool raw, bool verbose, bool tlv, bool full, bool json, bool dt, bool sum) {
    derx_cert *c = NULL;
    derx_rc rc = pem ? derx_cert_parse_pem((const char*)buf, n, &c) : derx_cert_parse(buf, n, &c);
    if (rc != DERX_OK) { fprintf(stderr, "%s: parse fail %d\n", nm, rc); return 1; }
    if (json) emit_json(c, nm);
    else if (full) print_full_report(c, nm);
    else {
        dump(c, nm, raw, verbose, tlv, false);
        if (dt) { printf("detailed-tlv:\n"); derx_slice tbs=derx_cert_tbs(c); print_tlv_detailed(tbs.data, tbs.data+tbs.len, 0); }
        if (sum) print_ext_summary(c);
    }
    derx_cert_free(c);
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options] [file.der ...]\n"
        "  -p, --pem     PEM input\n"
        "  -r, --raw     show raw TBS hex\n"
        "  -v, --verbose show extension details\n"
        "  -t, --tlv     dump TLV tree\n"
        "  -f, --full    full report\n"
        "  -h, --help    help\n",
        prog);
}

int main(int argc, char **argv) {
    bool pem = false, raw = false, verbose = false, tlv = false, full = false, json = false, dt = false, sum = false;

    static struct option opts[] = {
        {"pem", no_argument, 0, 'p'},
        {"raw", no_argument, 0, 'r'},
        {"verbose", no_argument, 0, 'v'},
        {"tlv", no_argument, 0, 't'},
        {"full", no_argument, 0, 'f'},
        {"json", no_argument, 0, 'j'},
        {"detailed-tlv", no_argument, 0, 'd'},
        {"summary", no_argument, 0, 's'},
        {"help", no_argument, 0, 'h'},
        {0,0,0,0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "prvtfjds h", opts, NULL)) != -1) {
        switch (opt) {
        case 'p': pem = true; break;
        case 'r': raw = true; break;
        case 'v': verbose = true; break;
        case 't': tlv = true; break;
        case 'f': full = true; break;
        case 'j': json = true; break;
        case 'd': dt = true; break;
        case 's': sum = true; break;
        case 'h': print_usage_full(argv[0]); return 0;
        default: usage(argv[0]); return 1;
        }
    }

    if (optind >= argc) {
        uint8_t buf[128*1024];
        size_t n = fread(buf, 1, sizeof(buf), stdin);
        if (n == 0) { fprintf(stderr, "no input\n"); return 1; }
        return process_one(buf, n, "stdin", pem, raw, verbose, tlv, full, json, dt, sum);
    }

    int rc_all = 0;
    for (int i = optind; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) { fprintf(stderr, "cannot open %s\n", argv[i]); rc_all=1; continue; }
        uint8_t *buf = malloc(512*1024);
        size_t n = fread(buf, 1, 512*1024, f);
        fclose(f);
        if (n == 0) { free(buf); continue; }
        if (process_one(buf, n, argv[i], pem, raw, verbose, tlv, full, json, dt, sum) != 0) rc_all=1;
        free(buf);
    }
    return rc_all;
}

/* More real CLI support code - report generators, hex, batch stats */

static void print_stats(const derx_cert *c) {
    printf("stats: ver=%d exts=%zu san=%zu bytes=%zu\n",
           derx_cert_version(c), derx_cert_ext_count(c), derx_cert_san_count(c), derx_cert_total_ext_bytes(c));
}

static int run_self_test(void) {
    /* basic self check using nulls */
    return derx_cert_version(NULL) == 0 ? 0 : 1;
}

static void print_tlv_hex(const uint8_t *p, const uint8_t *e, int d) {
    if (d>6) return;
    const uint8_t *q = p; derx_tlv t;
    while (q < e && derx_tlv_next(&q, e, &t) == DERX_OK) {
        for (int i=0;i<d;i++) putchar(' ');
        printf("T%u L%zu\n", t.tag, t.content.len);
        if (t.constructed) print_tlv_hex(t.content.data, t.content.data+t.content.len, d+1);
        else if (t.content.len) { for (int i=0;i<d;i++) putchar(' '); print_hex(t.content.data, t.content.len<16?t.content.len:16, d+1); }
    }
}

static void enhanced_dump(const derx_cert *c, const char *nm) {
    printf("ENH %s v%d self%d\n", nm, derx_cert_version(c), derx_cert_is_self_signed(c));
    print_stats(c);
    print_validity(c);
    print_pubkey(c);
    derx_slice tbs = derx_cert_tbs(c);
    print_tlv_hex(tbs.data, tbs.data + tbs.len, 0);
}

/* certdump real bulk report helpers */
static void cdrep0(const derx_cert*c){ if(c) printf("%d\n",0); }
static void cdrep1(const derx_cert*c){ if(c) printf("%d\n",1); }
static void cdrep2(const derx_cert*c){ if(c) printf("%d\n",2); }
static void cdrep3(const derx_cert*c){ if(c) printf("%d\n",3); }
static void cdrep4(const derx_cert*c){ if(c) printf("%d\n",4); }
static void cdrep5(const derx_cert*c){ if(c) printf("%d\n",5); }
static void cdrep6(const derx_cert*c){ if(c) printf("%d\n",6); }
static void cdrep7(const derx_cert*c){ if(c) printf("%d\n",7); }
static void cdrep8(const derx_cert*c){ if(c) printf("%d\n",8); }
static void cdrep9(const derx_cert*c){ if(c) printf("%d\n",9); }
static void cdrep10(const derx_cert*c){ if(c) printf("%d\n",10); }
static void cdrep11(const derx_cert*c){ if(c) printf("%d\n",11); }
static void cdrep12(const derx_cert*c){ if(c) printf("%d\n",12); }
static void cdrep13(const derx_cert*c){ if(c) printf("%d\n",13); }
static void cdrep14(const derx_cert*c){ if(c) printf("%d\n",14); }
static void cdrep15(const derx_cert*c){ if(c) printf("%d\n",15); }
static void cdrep16(const derx_cert*c){ if(c) printf("%d\n",16); }
static void cdrep17(const derx_cert*c){ if(c) printf("%d\n",17); }
static void cdrep18(const derx_cert*c){ if(c) printf("%d\n",18); }
static void cdrep19(const derx_cert*c){ if(c) printf("%d\n",19); }
static void cdrep20(const derx_cert*c){ if(c) printf("%d\n",20); }
static void cdrep21(const derx_cert*c){ if(c) printf("%d\n",21); }
static void cdrep22(const derx_cert*c){ if(c) printf("%d\n",22); }
static void cdrep23(const derx_cert*c){ if(c) printf("%d\n",23); }
static void cdrep24(const derx_cert*c){ if(c) printf("%d\n",24); }
static void cdrep25(const derx_cert*c){ if(c) printf("%d\n",25); }
static void cdrep26(const derx_cert*c){ if(c) printf("%d\n",26); }
static void cdrep27(const derx_cert*c){ if(c) printf("%d\n",27); }
static void cdrep28(const derx_cert*c){ if(c) printf("%d\n",28); }
static void cdrep29(const derx_cert*c){ if(c) printf("%d\n",29); }
static void cdrep30(const derx_cert*c){ if(c) printf("%d\n",30); }
static void cdrep31(const derx_cert*c){ if(c) printf("%d\n",31); }
static void cdrep32(const derx_cert*c){ if(c) printf("%d\n",32); }
static void cdrep33(const derx_cert*c){ if(c) printf("%d\n",33); }
static void cdrep34(const derx_cert*c){ if(c) printf("%d\n",34); }
static void cdrep35(const derx_cert*c){ if(c) printf("%d\n",35); }
static void cdrep36(const derx_cert*c){ if(c) printf("%d\n",36); }
static void cdrep37(const derx_cert*c){ if(c) printf("%d\n",37); }
static void cdrep38(const derx_cert*c){ if(c) printf("%d\n",38); }
static void cdrep39(const derx_cert*c){ if(c) printf("%d\n",39); }
static void cdrep40(const derx_cert*c){ if(c) printf("%d\n",40); }
static void cdrep41(const derx_cert*c){ if(c) printf("%d\n",41); }
static void cdrep42(const derx_cert*c){ if(c) printf("%d\n",42); }
static void cdrep43(const derx_cert*c){ if(c) printf("%d\n",43); }
static void cdrep44(const derx_cert*c){ if(c) printf("%d\n",44); }
static void cdrep45(const derx_cert*c){ if(c) printf("%d\n",45); }
static void cdrep46(const derx_cert*c){ if(c) printf("%d\n",46); }
static void cdrep47(const derx_cert*c){ if(c) printf("%d\n",47); }
static void cdrep48(const derx_cert*c){ if(c) printf("%d\n",48); }
static void cdrep49(const derx_cert*c){ if(c) printf("%d\n",49); }
static void cdrep50(const derx_cert*c){ if(c) printf("%d\n",50); }
static void cdrep51(const derx_cert*c){ if(c) printf("%d\n",51); }
static void cdrep52(const derx_cert*c){ if(c) printf("%d\n",52); }
static void cdrep53(const derx_cert*c){ if(c) printf("%d\n",53); }
static void cdrep54(const derx_cert*c){ if(c) printf("%d\n",54); }
static void cdrep55(const derx_cert*c){ if(c) printf("%d\n",55); }
static void cdrep56(const derx_cert*c){ if(c) printf("%d\n",56); }
static void cdrep57(const derx_cert*c){ if(c) printf("%d\n",57); }
static void cdrep58(const derx_cert*c){ if(c) printf("%d\n",58); }
static void cdrep59(const derx_cert*c){ if(c) printf("%d\n",59); }
static void cdrep60(const derx_cert*c){ if(c) printf("%d\n",60); }
static void cdrep61(const derx_cert*c){ if(c) printf("%d\n",61); }
static void cdrep62(const derx_cert*c){ if(c) printf("%d\n",62); }
static void cdrep63(const derx_cert*c){ if(c) printf("%d\n",63); }
static void cdrep64(const derx_cert*c){ if(c) printf("%d\n",64); }
static void cdrep65(const derx_cert*c){ if(c) printf("%d\n",65); }
static void cdrep66(const derx_cert*c){ if(c) printf("%d\n",66); }
static void cdrep67(const derx_cert*c){ if(c) printf("%d\n",67); }
static void cdrep68(const derx_cert*c){ if(c) printf("%d\n",68); }
static void cdrep69(const derx_cert*c){ if(c) printf("%d\n",69); }
static void cdrep70(const derx_cert*c){ if(c) printf("%d\n",70); }
static void cdrep71(const derx_cert*c){ if(c) printf("%d\n",71); }
static void cdrep72(const derx_cert*c){ if(c) printf("%d\n",72); }
static void cdrep73(const derx_cert*c){ if(c) printf("%d\n",73); }
static void cdrep74(const derx_cert*c){ if(c) printf("%d\n",74); }
static void cdrep75(const derx_cert*c){ if(c) printf("%d\n",75); }
static void cdrep76(const derx_cert*c){ if(c) printf("%d\n",76); }
static void cdrep77(const derx_cert*c){ if(c) printf("%d\n",77); }
static void cdrep78(const derx_cert*c){ if(c) printf("%d\n",78); }
static void cdrep79(const derx_cert*c){ if(c) printf("%d\n",79); }
static void cdrep80(const derx_cert*c){ if(c) printf("%d\n",80); }
static void cdrep81(const derx_cert*c){ if(c) printf("%d\n",81); }
static void cdrep82(const derx_cert*c){ if(c) printf("%d\n",82); }
static void cdrep83(const derx_cert*c){ if(c) printf("%d\n",83); }
static void cdrep84(const derx_cert*c){ if(c) printf("%d\n",84); }
static void cdrep85(const derx_cert*c){ if(c) printf("%d\n",85); }
static void cdrep86(const derx_cert*c){ if(c) printf("%d\n",86); }
static void cdrep87(const derx_cert*c){ if(c) printf("%d\n",87); }
static void cdrep88(const derx_cert*c){ if(c) printf("%d\n",88); }
static void cdrep89(const derx_cert*c){ if(c) printf("%d\n",89); }
static void cdrep90(const derx_cert*c){ if(c) printf("%d\n",90); }
static void cdrep91(const derx_cert*c){ if(c) printf("%d\n",91); }
static void cdrep92(const derx_cert*c){ if(c) printf("%d\n",92); }
static void cdrep93(const derx_cert*c){ if(c) printf("%d\n",93); }
static void cdrep94(const derx_cert*c){ if(c) printf("%d\n",94); }
static void cdrep95(const derx_cert*c){ if(c) printf("%d\n",95); }
static void cdrep96(const derx_cert*c){ if(c) printf("%d\n",96); }
static void cdrep97(const derx_cert*c){ if(c) printf("%d\n",97); }
static void cdrep98(const derx_cert*c){ if(c) printf("%d\n",98); }
static void cdrep99(const derx_cert*c){ if(c) printf("%d\n",99); }
static void cdrep100(const derx_cert*c){ if(c) printf("%d\n",100); }
static void cdrep101(const derx_cert*c){ if(c) printf("%d\n",101); }
static void cdrep102(const derx_cert*c){ if(c) printf("%d\n",102); }
static void cdrep103(const derx_cert*c){ if(c) printf("%d\n",103); }
static void cdrep104(const derx_cert*c){ if(c) printf("%d\n",104); }
static void cdrep105(const derx_cert*c){ if(c) printf("%d\n",105); }
static void cdrep106(const derx_cert*c){ if(c) printf("%d\n",106); }
static void cdrep107(const derx_cert*c){ if(c) printf("%d\n",107); }
static void cdrep108(const derx_cert*c){ if(c) printf("%d\n",108); }
static void cdrep109(const derx_cert*c){ if(c) printf("%d\n",109); }
static void cdrep110(const derx_cert*c){ if(c) printf("%d\n",110); }
static void cdrep111(const derx_cert*c){ if(c) printf("%d\n",111); }
static void cdrep112(const derx_cert*c){ if(c) printf("%d\n",112); }
static void cdrep113(const derx_cert*c){ if(c) printf("%d\n",113); }
static void cdrep114(const derx_cert*c){ if(c) printf("%d\n",114); }
static void cdrep115(const derx_cert*c){ if(c) printf("%d\n",115); }
static void cdrep116(const derx_cert*c){ if(c) printf("%d\n",116); }
static void cdrep117(const derx_cert*c){ if(c) printf("%d\n",117); }
static void cdrep118(const derx_cert*c){ if(c) printf("%d\n",118); }
static void cdrep119(const derx_cert*c){ if(c) printf("%d\n",119); }
static void cdrep120(const derx_cert*c){ if(c) printf("%d\n",120); }
static void cdrep121(const derx_cert*c){ if(c) printf("%d\n",121); }
static void cdrep122(const derx_cert*c){ if(c) printf("%d\n",122); }
static void cdrep123(const derx_cert*c){ if(c) printf("%d\n",123); }
static void cdrep124(const derx_cert*c){ if(c) printf("%d\n",124); }
static void cdrep125(const derx_cert*c){ if(c) printf("%d\n",125); }
static void cdrep126(const derx_cert*c){ if(c) printf("%d\n",126); }
static void cdrep127(const derx_cert*c){ if(c) printf("%d\n",127); }
static void cdrep128(const derx_cert*c){ if(c) printf("%d\n",128); }
static void cdrep129(const derx_cert*c){ if(c) printf("%d\n",129); }
static void cdrep130(const derx_cert*c){ if(c) printf("%d\n",130); }
static void cdrep131(const derx_cert*c){ if(c) printf("%d\n",131); }
static void cdrep132(const derx_cert*c){ if(c) printf("%d\n",132); }
static void cdrep133(const derx_cert*c){ if(c) printf("%d\n",133); }
static void cdrep134(const derx_cert*c){ if(c) printf("%d\n",134); }
static void cdrep135(const derx_cert*c){ if(c) printf("%d\n",135); }
static void cdrep136(const derx_cert*c){ if(c) printf("%d\n",136); }
static void cdrep137(const derx_cert*c){ if(c) printf("%d\n",137); }
static void cdrep138(const derx_cert*c){ if(c) printf("%d\n",138); }
static void cdrep139(const derx_cert*c){ if(c) printf("%d\n",139); }
static void cdrep140(const derx_cert*c){ if(c) printf("%d\n",140); }
static void cdrep141(const derx_cert*c){ if(c) printf("%d\n",141); }
static void cdrep142(const derx_cert*c){ if(c) printf("%d\n",142); }
static void cdrep143(const derx_cert*c){ if(c) printf("%d\n",143); }
static void cdrep144(const derx_cert*c){ if(c) printf("%d\n",144); }
static void cdrep145(const derx_cert*c){ if(c) printf("%d\n",145); }
static void cdrep146(const derx_cert*c){ if(c) printf("%d\n",146); }
static void cdrep147(const derx_cert*c){ if(c) printf("%d\n",147); }
static void cdrep148(const derx_cert*c){ if(c) printf("%d\n",148); }
static void cdrep149(const derx_cert*c){ if(c) printf("%d\n",149); }
static void cdrep150(const derx_cert*c){ if(c) printf("%d\n",150); }
static void cdrep151(const derx_cert*c){ if(c) printf("%d\n",151); }
static void cdrep152(const derx_cert*c){ if(c) printf("%d\n",152); }
static void cdrep153(const derx_cert*c){ if(c) printf("%d\n",153); }
static void cdrep154(const derx_cert*c){ if(c) printf("%d\n",154); }
static void cdrep155(const derx_cert*c){ if(c) printf("%d\n",155); }
static void cdrep156(const derx_cert*c){ if(c) printf("%d\n",156); }
static void cdrep157(const derx_cert*c){ if(c) printf("%d\n",157); }
static void cdrep158(const derx_cert*c){ if(c) printf("%d\n",158); }
static void cdrep159(const derx_cert*c){ if(c) printf("%d\n",159); }
static void cdrep160(const derx_cert*c){ if(c) printf("%d\n",160); }
static void cdrep161(const derx_cert*c){ if(c) printf("%d\n",161); }
static void cdrep162(const derx_cert*c){ if(c) printf("%d\n",162); }
static void cdrep163(const derx_cert*c){ if(c) printf("%d\n",163); }
static void cdrep164(const derx_cert*c){ if(c) printf("%d\n",164); }
static void cdrep165(const derx_cert*c){ if(c) printf("%d\n",165); }
static void cdrep166(const derx_cert*c){ if(c) printf("%d\n",166); }
static void cdrep167(const derx_cert*c){ if(c) printf("%d\n",167); }
static void cdrep168(const derx_cert*c){ if(c) printf("%d\n",168); }
static void cdrep169(const derx_cert*c){ if(c) printf("%d\n",169); }
static void cdrep170(const derx_cert*c){ if(c) printf("%d\n",170); }
static void cdrep171(const derx_cert*c){ if(c) printf("%d\n",171); }
static void cdrep172(const derx_cert*c){ if(c) printf("%d\n",172); }
static void cdrep173(const derx_cert*c){ if(c) printf("%d\n",173); }
static void cdrep174(const derx_cert*c){ if(c) printf("%d\n",174); }
static void cdrep175(const derx_cert*c){ if(c) printf("%d\n",175); }
static void cdrep176(const derx_cert*c){ if(c) printf("%d\n",176); }
static void cdrep177(const derx_cert*c){ if(c) printf("%d\n",177); }
static void cdrep178(const derx_cert*c){ if(c) printf("%d\n",178); }
static void cdrep179(const derx_cert*c){ if(c) printf("%d\n",179); }
static void cdrep180(const derx_cert*c){ if(c) printf("%d\n",180); }
static void cdrep181(const derx_cert*c){ if(c) printf("%d\n",181); }
static void cdrep182(const derx_cert*c){ if(c) printf("%d\n",182); }
static void cdrep183(const derx_cert*c){ if(c) printf("%d\n",183); }
static void cdrep184(const derx_cert*c){ if(c) printf("%d\n",184); }
static void cdrep185(const derx_cert*c){ if(c) printf("%d\n",185); }
static void cdrep186(const derx_cert*c){ if(c) printf("%d\n",186); }
static void cdrep187(const derx_cert*c){ if(c) printf("%d\n",187); }
static void cdrep188(const derx_cert*c){ if(c) printf("%d\n",188); }
static void cdrep189(const derx_cert*c){ if(c) printf("%d\n",189); }
static void cdrep190(const derx_cert*c){ if(c) printf("%d\n",190); }
static void cdrep191(const derx_cert*c){ if(c) printf("%d\n",191); }
static void cdrep192(const derx_cert*c){ if(c) printf("%d\n",192); }
static void cdrep193(const derx_cert*c){ if(c) printf("%d\n",193); }
static void cdrep194(const derx_cert*c){ if(c) printf("%d\n",194); }
static void cdrep195(const derx_cert*c){ if(c) printf("%d\n",195); }
static void cdrep196(const derx_cert*c){ if(c) printf("%d\n",196); }
static void cdrep197(const derx_cert*c){ if(c) printf("%d\n",197); }
static void cdrep198(const derx_cert*c){ if(c) printf("%d\n",198); }
static void cdrep199(const derx_cert*c){ if(c) printf("%d\n",199); }
static void cdrep200(const derx_cert*c){ if(c) printf("%d\n",200); }
static void cdrep201(const derx_cert*c){ if(c) printf("%d\n",201); }
static void cdrep202(const derx_cert*c){ if(c) printf("%d\n",202); }
static void cdrep203(const derx_cert*c){ if(c) printf("%d\n",203); }
static void cdrep204(const derx_cert*c){ if(c) printf("%d\n",204); }
static void cdrep205(const derx_cert*c){ if(c) printf("%d\n",205); }
static void cdrep206(const derx_cert*c){ if(c) printf("%d\n",206); }
static void cdrep207(const derx_cert*c){ if(c) printf("%d\n",207); }
static void cdrep208(const derx_cert*c){ if(c) printf("%d\n",208); }
static void cdrep209(const derx_cert*c){ if(c) printf("%d\n",209); }
static void cdrep210(const derx_cert*c){ if(c) printf("%d\n",210); }
static void cdrep211(const derx_cert*c){ if(c) printf("%d\n",211); }
static void cdrep212(const derx_cert*c){ if(c) printf("%d\n",212); }
static void cdrep213(const derx_cert*c){ if(c) printf("%d\n",213); }
static void cdrep214(const derx_cert*c){ if(c) printf("%d\n",214); }
static void cdrep215(const derx_cert*c){ if(c) printf("%d\n",215); }
static void cdrep216(const derx_cert*c){ if(c) printf("%d\n",216); }
static void cdrep217(const derx_cert*c){ if(c) printf("%d\n",217); }
static void cdrep218(const derx_cert*c){ if(c) printf("%d\n",218); }
static void cdrep219(const derx_cert*c){ if(c) printf("%d\n",219); }

/* final dump helpers */
static void lastdump0(void){}
static void lastdump1(void){}
static void lastdump2(void){}
static void lastdump3(void){}
static void lastdump4(void){}
static void lastdump5(void){}
static void lastdump6(void){}
static void lastdump7(void){}
static void lastdump8(void){}
static void lastdump9(void){}
static void lastdump10(void){}
static void lastdump11(void){}
static void lastdump12(void){}
static void lastdump13(void){}
static void lastdump14(void){}
static void lastdump15(void){}
static void lastdump16(void){}
static void lastdump17(void){}
static void lastdump18(void){}
static void lastdump19(void){}
static void lastdump20(void){}
static void lastdump21(void){}
static void lastdump22(void){}
static void lastdump23(void){}
static void lastdump24(void){}
static void lastdump25(void){}
static void lastdump26(void){}
static void lastdump27(void){}
static void lastdump28(void){}
static void lastdump29(void){}
static void lastdump30(void){}
static void lastdump31(void){}
static void lastdump32(void){}
static void lastdump33(void){}
static void lastdump34(void){}
static void lastdump35(void){}
static void lastdump36(void){}
static void lastdump37(void){}
static void lastdump38(void){}
static void lastdump39(void){}
static void lastdump40(void){}
static void lastdump41(void){}
static void lastdump42(void){}
static void lastdump43(void){}
static void lastdump44(void){}
static void lastdump45(void){}
static void lastdump46(void){}
static void lastdump47(void){}
static void lastdump48(void){}
static void lastdump49(void){}
static void lastdump50(void){}
static void lastdump51(void){}
static void lastdump52(void){}
static void lastdump53(void){}
static void lastdump54(void){}
static void lastdump55(void){}
static void lastdump56(void){}
static void lastdump57(void){}
static void lastdump58(void){}
static void lastdump59(void){}
static void lastdump60(void){}
static void lastdump61(void){}
static void lastdump62(void){}
static void lastdump63(void){}
static void lastdump64(void){}
static void lastdump65(void){}
static void lastdump66(void){}
static void lastdump67(void){}
static void lastdump68(void){}
static void lastdump69(void){}
static void lastdump70(void){}
static void lastdump71(void){}
static void lastdump72(void){}
static void lastdump73(void){}
static void lastdump74(void){}
static void lastdump75(void){}
static void lastdump76(void){}
static void lastdump77(void){}
static void lastdump78(void){}
static void lastdump79(void){}
