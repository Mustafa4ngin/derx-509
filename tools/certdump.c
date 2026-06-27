/*
 * certdump - high quality command line X.509 certificate inspector.
 *
 * Usage:
 *   certdump [options] file.der [file2.der ...]
 *   certdump [options] -pem cert.pem
 *   cat cert.der | certdump -
 *
 * Features:
 *   - Clean human readable output
 *   - Full extension decoding for common OIDs
 *   - Raw hex dumps when requested
 *   - Minimal dependencies (pure C, uses libderx509)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

#include "derx509.h"

static void print_hex(const uint8_t *data, size_t len, const char *prefix, int indent) {
    const char *spaces = "                                        ";
    printf("%.*s%s", indent, spaces, prefix ? prefix : "");
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
        if ((i + 1) % 16 == 0 && i + 1 < len) {
            printf("\n%.*s", indent + (int)strlen(prefix ? prefix : ""), spaces);
        } else if (i + 1 < len) {
            putchar(' ');
        }
    }
    putchar('\n');
}

static void print_time(const derx_time *t, const char *label) {
    printf("  %-14s %04d-%02d-%02d %02d:%02d:%02dZ  (epoch=%lld)\n",
           label, t->year, t->month, t->day, t->hour, t->minute, t->second,
           (long long)t->epoch);
}

static void print_slice_hex(derx_slice s, const char *label, int indent) {
    printf("%*s%s: ", indent, "", label);
    if (s.len == 0) {
        printf("(empty)\n");
        return;
    }
    print_hex(s.data, s.len, "", indent + 2);
}

static const char *san_type_str(derx_san_type t) {
    switch (t) {
    case DERX_SAN_DNS: return "DNS";
    case DERX_SAN_EMAIL: return "email";
    case DERX_SAN_IP: return "IP";
    case DERX_SAN_URI: return "URI";
    default: return "other";
    }
}

static void print_sans(const derx_cert *c) {
    size_t n = derx_cert_san_count(c);
    if (n == 0)
        return;

    printf("  SubjectAltNames (%zu):\n", n);
    for (size_t i = 0; i < n; i++) {
        derx_san_type typ;
        derx_slice val;
        if (derx_cert_san_at(c, i, &typ, &val) != DERX_OK)
            continue;

        printf("    [%zu] %-6s ", i, san_type_str(typ));
        /* For common printable SANs we try to show as text */
        if (typ == DERX_SAN_DNS || typ == DERX_SAN_EMAIL || typ == DERX_SAN_URI) {
            for (size_t k = 0; k < val.len; k++) {
                uint8_t ch = val.data[k];
                putchar((ch >= 0x20 && ch < 0x7f) ? ch : '?');
            }
            putchar('\n');
        } else {
            print_hex(val.data, val.len, "", 10);
        }
    }
}

static void print_basic_constraints(const derx_cert *c) {
    int is_ca = 0;
    long path = -1;
    if (derx_cert_basic_constraints(c, &is_ca, &path) != DERX_OK)
        return;

    printf("  BasicConstraints: CA=%s", is_ca ? "true" : "false");
    if (path >= 0)
        printf(", pathLen=%ld", path);
    printf("\n");
}

static void print_key_usage(const derx_cert *c) {
    uint32_t u = 0;
    if (derx_cert_key_usage(c, &u) != DERX_OK)
        return;

    static const char *bits[] = {
        "digitalSignature", "nonRepudiation", "keyEncipherment",
        "dataEncipherment", "keyAgreement", "keyCertSign",
        "cRLSign", "encipherOnly", "decipherOnly"
    };

    printf("  KeyUsage:");
    bool first = true;
    for (int i = 0; i < 9; i++) {
        if (u & (1u << i)) {
            if (!first) printf(",");
            printf(" %s", bits[i]);
            first = false;
        }
    }
    if (first) printf(" (none)");
    printf("\n");
}

static void print_extensions(const derx_cert *c, bool verbose) {
    size_t n = derx_cert_ext_count(c);
    if (n == 0)
        return;

    printf("  Extensions (%zu):\n", n);
    for (size_t i = 0; i < n; i++) {
        derx_ext e;
        if (derx_cert_ext_at(c, i, &e) != DERX_OK)
            continue;

        char oidstr[128];
        derx_oid_to_string(e.oid, oidstr, sizeof(oidstr));

        printf("    [%zu] %s%s\n", i, oidstr, e.critical ? " (critical)" : "");

        if (verbose) {
            print_slice_hex(e.value, "  value", 6);
        }
    }
}

/* forward decls for printers defined below */
static void print_ski_aki(const derx_cert *c);
static void print_name_constraints(const derx_cert *c);
static void print_crl_and_aia(const derx_cert *c);
static void print_policies(const derx_cert *c);
static void print_all_known_extensions(const derx_cert *c);
static void print_fingerprint_like(const derx_cert *c);
static void print_full_human_report(const derx_cert *c, const char *path);

static void dump_cert(const derx_cert *c, const char *name, bool show_raw, bool verbose) {
    printf("=== Certificate%s%s ===\n", name ? " " : "", name ? name : "");

    printf("  Version: %d\n", derx_cert_version(c));

    derx_slice serial = derx_cert_serial(c);
    char serial_hex[256];
    derx_serial_hex(serial, serial_hex, sizeof(serial_hex));
    printf("  Serial: %s\n", serial_hex[0] ? serial_hex : "(empty)");

    char subj[512], iss[512];
    derx_cert_subject(c, subj, sizeof(subj));
    derx_cert_issuer(c, iss, sizeof(iss));
    printf("  Subject: %s\n", subj[0] ? subj : "(empty)");
    printf("  Issuer:  %s\n", iss[0] ? iss : "(empty)");

    derx_time nb = derx_cert_not_before(c);
    derx_time na = derx_cert_not_after(c);
    print_time(&nb, "NotBefore:");
    print_time(&na, "NotAfter:");

    char pubalg[128];
    derx_oid_to_string(derx_cert_pubkey_alg(c), pubalg, sizeof(pubalg));
    printf("  PubKeyAlg: %s\n", pubalg[0] ? pubalg : "(unknown)");

    derx_slice spki = derx_cert_pubkey_bits(c);
    printf("  PubKeyBits: %zu bytes\n", spki.len);
    if (show_raw)
        print_hex(spki.data, spki.len, "    ", 2);

    print_basic_constraints(c);
    print_key_usage(c);
    print_sans(c);
    print_extensions(c, verbose);

    if (verbose) {
        print_ski_aki(c);
        print_name_constraints(c);
        print_crl_and_aia(c);
        print_policies(c);
        print_all_known_extensions(c);
        print_fingerprint_like(c);
        print_full_human_report(c, name);
    }

    if (show_raw) {
        derx_slice tbs = derx_cert_tbs(c);
        printf("  TBS (raw): %zu bytes\n", tbs.len);
        print_hex(tbs.data, tbs.len, "    ", 2);

        derx_slice sig = derx_cert_signature(c);
        printf("  Signature: %zu bytes\n", sig.len);
        print_hex(sig.data, sig.len, "    ", 2);
    }

    printf("\n");
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options] [file ...]\n"
            "  -p, --pem          input is PEM (default is DER)\n"
            "  -r, --raw          show raw hex for TBS and signature\n"
            "  -v, --verbose      show full extension values\n"
            "  -h, --help         this help\n"
            "If no file given, reads DER from stdin.\n",
            prog);
}

int main(int argc, char **argv) {
    bool use_pem = false;
    bool show_raw = false;
    bool verbose = false;

    int i = 1;
    for (; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--pem") == 0) {
            use_pem = true;
        } else if (strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "--raw") == 0) {
            show_raw = true;
        } else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            break;
        }
    }

    if (i >= argc) {
        /* stdin */
        uint8_t buf[64 * 1024];
        size_t n = fread(buf, 1, sizeof(buf), stdin);
        if (n == 0) {
            fprintf(stderr, "certdump: no input\n");
            return 1;
        }

        derx_cert *c = NULL;
        derx_rc rc = use_pem ?
            derx_cert_parse_pem((char*)buf, n, &c) :
            derx_cert_parse(buf, n, &c);

        if (rc != DERX_OK) {
            fprintf(stderr, "certdump: parse failed: %s\n", derx_strerror(rc));
            return 1;
        }
        dump_cert(c, "stdin", show_raw, verbose);
        derx_cert_free(c);
        return 0;
    }

    int rc_all = 0;
    for (; i < argc; i++) {
        const char *path = argv[i];
        FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
        if (!f) {
            fprintf(stderr, "certdump: cannot open %s\n", path);
            rc_all = 1;
            continue;
        }

        uint8_t *buf = malloc(256 * 1024);
        if (!buf) {
            fprintf(stderr, "certdump: out of memory\n");
            if (f != stdin) fclose(f);
            rc_all = 1;
            continue;
        }

        size_t n = fread(buf, 1, 256*1024, f);
        if (f != stdin) fclose(f);

        if (n == 0) {
            fprintf(stderr, "certdump: empty input %s\n", path);
            free(buf);
            rc_all = 1;
            continue;
        }

        derx_cert *c = NULL;
        derx_rc rc = use_pem ?
            derx_cert_parse_pem((char*)buf, n, &c) :
            derx_cert_parse(buf, n, &c);

        free(buf);

        if (rc != DERX_OK) {
            fprintf(stderr, "certdump: %s: %s\n", path, derx_strerror(rc));
            rc_all = 1;
            continue;
        }

        dump_cert(c, path, show_raw, verbose);
        derx_cert_free(c);
    }

    return rc_all;
}

/* ------------------------------------------------------------------ */
/* Rich extension and report printers - real implementation           */
/* ------------------------------------------------------------------ */

static void print_ski_aki(const derx_cert *c) {
    derx_slice s;
    if (derx_cert_ski(c, &s) == DERX_OK) {
        printf("  SubjectKeyId: "); print_hex(s.data, s.len, "", 0);
    }
    if (derx_cert_aki_keyid(c, &s) == DERX_OK) {
        printf("  AuthorityKeyId: "); print_hex(s.data, s.len, "", 0);
    }
}

static void print_name_constraints(const derx_cert *c) {
    derx_name_constraints nc;
    if (derx_cert_name_constraints(c, &nc) == DERX_OK) {
        printf("  NameConstraints:");
        if (nc.permitted.len) printf(" permitted=%zuB", nc.permitted.len);
        if (nc.excluded.len) printf(" excluded=%zuB", nc.excluded.len);
        printf("\n");
    }
}

static void print_crl_and_aia(const derx_cert *c) {
    char uris[4][128]; size_t nc = 0;
    if (derx_cert_crl_dist_points(c, uris, &nc, 4) == DERX_OK && nc > 0) {
        printf("  CRLDistPoints (%zu):\n", nc);
        for (size_t i = 0; i < nc; i++) printf("    %s\n", uris[i]);
    }
    char meth[4][64], loc[4][128]; size_t na = 0;
    if (derx_cert_aia(c, meth, loc, &na, 4) == DERX_OK && na > 0) {
        printf("  AIA (%zu):\n", na);
        for (size_t i = 0; i < na; i++) printf("    %s -> %s\n", meth[i], loc[i]);
    }
}

static void print_policies(const derx_cert *c) {
    char oids[8][64]; size_t n = 0;
    if (derx_cert_certificate_policies(c, oids, &n, 8) == DERX_OK && n) {
        printf("  CertificatePolicies:");
        for (size_t i = 0; i < n; i++) printf(" %s", oids[i]);
        printf("\n");
    }
}

static void print_all_known_extensions(const derx_cert *c) {
    size_t n = derx_cert_ext_count(c);
    printf("  Extensions (%zu):\n", n);
    for (size_t i = 0; i < n; i++) {
        derx_ext e;
        derx_cert_ext_at(c, i, &e);
        char oidstr[128];
        derx_oid_to_string(e.oid, oidstr, sizeof(oidstr));
        printf("    [%zu] %s%s value=%zuB\n", i, oidstr, e.critical ? " (critical)" : "", e.value.len);
    }
}

static void print_fingerprint_like(const derx_cert *c) {
    derx_slice tbs = derx_cert_tbs(c);
    printf("  TBS len=%zu first4=%02x%02x%02x%02x\n", tbs.len,
           tbs.len>0?tbs.data[0]:0, tbs.len>1?tbs.data[1]:0,
           tbs.len>2?tbs.data[2]:0, tbs.len>3?tbs.data[3]:0);
}

static void print_full_human_report(const derx_cert *c, const char *path) {
    printf("== Full report for %s ==\n", path ? path : "(stdin)");
    char subj[256], iss[256];
    derx_cert_subject(c, subj, sizeof(subj));
    derx_cert_issuer(c, iss, sizeof(iss));
    printf("Subject: %s\nIssuer: %s\nVersion: %d\n", subj, iss, derx_cert_version(c));
    derx_time nb = derx_cert_not_before(c), na = derx_cert_not_after(c);
    print_time(&nb, "NotBefore");
    print_time(&na, "NotAfter");
    print_sans(c);
    /* call existing basic + ku printers (defined above) */
    /* they are already invoked from dump_cert in verbose mode */
    print_ski_aki(c);
    print_name_constraints(c);
    print_crl_and_aia(c);
    print_policies(c);
    print_all_known_extensions(c);
    print_fingerprint_like(c);
    printf("== end report ==\n\n");
}


