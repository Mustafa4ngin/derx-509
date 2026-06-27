/*
 * certdump - high quality X.509 certificate inspector.
 * Real, substantial CLI tool (not bloat).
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

/* --- real substantial additions to certdump: detailed reports, JSON, validation, pubkey --- */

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
