/*
 * derx509 - a small, dependency-free ASN.1 DER decoder and X.509 v3
 * certificate parser. Public C API.
 *
 * Parsing is zero-copy: slices returned by the accessors point into the
 * certificate's own buffer and stay valid until derx_cert_free().
 */
#ifndef DERX509_H
#define DERX509_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DERX_VERSION_MAJOR 0
#define DERX_VERSION_MINOR 1
#define DERX_VERSION_PATCH 0

typedef enum derx_rc {
    DERX_OK = 0,
    DERX_CORRUPT = -1,     /* malformed DER / structure        */
    DERX_NOMEM = -2,       /* allocation failed                */
    DERX_INVAL = -3,       /* bad argument                     */
    DERX_UNSUPPORTED = -4, /* well-formed but unsupported      */
    DERX_NOTFOUND = -5,    /* requested field/extension absent */
    DERX_VERIFY = -6       /* structural verification failed   */
} derx_rc;

/* A borrowed, length-delimited byte slice. */
typedef struct derx_slice {
    const uint8_t *data;
    size_t len;
} derx_slice;

/* Broken-down UTC time plus normalized epoch seconds. */
typedef struct derx_time {
    int year, month, day, hour, minute, second;
    int64_t epoch;
} derx_time;

typedef struct derx_cert derx_cert;

/* ------------------------------------------------------------------ */
/* lifecycle                                                          */
/* ------------------------------------------------------------------ */

derx_rc derx_cert_parse(const uint8_t *der, size_t len, derx_cert **out);
derx_rc derx_cert_parse_pem(const char *pem, size_t len, derx_cert **out);
void derx_cert_free(derx_cert *cert);

/* ------------------------------------------------------------------ */
/* certificate accessors                                              */
/* ------------------------------------------------------------------ */

int derx_cert_version(const derx_cert *c);        /* 1, 2 or 3            */
derx_slice derx_cert_serial(const derx_cert *c);  /* raw INTEGER bytes    */
derx_slice derx_cert_tbs(const derx_cert *c);     /* raw TBSCertificate   */
derx_slice derx_cert_sig_alg(const derx_cert *c); /* signatureAlgorithm OID */
derx_slice derx_cert_signature(const derx_cert *c); /* signatureValue bits */
derx_time derx_cert_not_before(const derx_cert *c);
derx_time derx_cert_not_after(const derx_cert *c);

/* Distinguished names rendered RFC4514-style into `buf`; returns the length
 * that would be written (may exceed `cap`). */
size_t derx_cert_subject(const derx_cert *c, char *buf, size_t cap);
size_t derx_cert_issuer(const derx_cert *c, char *buf, size_t cap);

derx_slice derx_cert_pubkey_alg(const derx_cert *c);  /* OID  */
derx_slice derx_cert_pubkey_bits(const derx_cert *c); /* BIT STRING content */

/* ------------------------------------------------------------------ */
/* extensions                                                         */
/* ------------------------------------------------------------------ */

typedef struct derx_ext {
    derx_slice oid;   /* extnID (raw OID bytes)                  */
    int critical;
    derx_slice value; /* extnValue: the inner DER (OCTET content) */
} derx_ext;

size_t derx_cert_ext_count(const derx_cert *c);
derx_rc derx_cert_ext_at(const derx_cert *c, size_t i, derx_ext *out);
derx_rc derx_cert_ext_by_oid(const derx_cert *c, const char *oid_dotted,
                             derx_ext *out);

/* Subject Alternative Names (parsed from the SAN extension). */
typedef enum derx_san_type {
    DERX_SAN_OTHER = 0,
    DERX_SAN_EMAIL = 1,
    DERX_SAN_DNS = 2,
    DERX_SAN_URI = 6,
    DERX_SAN_IP = 7
} derx_san_type;

size_t derx_cert_san_count(const derx_cert *c);
derx_rc derx_cert_san_at(const derx_cert *c, size_t i, derx_san_type *type,
                         derx_slice *value);

/* BasicConstraints: sets *is_ca, and *path_len (-1 if unbounded/absent). */
derx_rc derx_cert_basic_constraints(const derx_cert *c, int *is_ca,
                                    long *path_len);
/* KeyUsage bit field (X.509 bit order), or DERX_NOTFOUND. */
derx_rc derx_cert_key_usage(const derx_cert *c, uint32_t *usage);

/* ExtendedKeyUsage: fills up to `max` dotted OIDs. Returns OK if the extension existed. */
derx_rc derx_cert_ext_key_usage(const derx_cert *c, char oids[][64], size_t *count, size_t max);

/* SubjectKeyIdentifier (raw OCTET content) */
derx_rc derx_cert_ski(const derx_cert *c, derx_slice *out);
/* AuthorityKeyIdentifier keyid (if present) */
derx_rc derx_cert_aki_keyid(const derx_cert *c, derx_slice *out);

/* NameConstraints (permitted/excluded GeneralSubtrees as raw slices) */
typedef struct derx_name_constraints {
    derx_slice permitted;
    derx_slice excluded;
} derx_name_constraints;
derx_rc derx_cert_name_constraints(const derx_cert *c, derx_name_constraints *out);

/* Collect CRL DP URIs (simplified). */
derx_rc derx_cert_crl_dist_points(const derx_cert *c, char uris[][128], size_t *count, size_t max);

/* Authority Information Access (method + location pairs). */
derx_rc derx_cert_aia(const derx_cert *c, char methods[][64], char locations[][128], size_t *count, size_t max);

/* Certificate Policies OIDs. */
derx_rc derx_cert_certificate_policies(const derx_cert *c, char oids[][64], size_t *count, size_t max);

/* ------------------------------------------------------------------ */
/* PEM, OID, chain, diagnostics                                       */
/* ------------------------------------------------------------------ */

/* Decode the first PEM block (optionally matching `label`, e.g. "CERTIFICATE")
 * into a freshly malloc'd DER buffer. */
derx_rc derx_pem_to_der(const char *pem, size_t len, const char *label,
                        uint8_t **der, size_t *der_len);

/* Render an OID's raw bytes as dotted decimal into `buf`. */
size_t derx_oid_to_string(derx_slice oid, char *buf, size_t cap);

/* Render a DER INTEGER (serial) as lowercase hex (leading zero stripped). */
size_t derx_serial_hex(derx_slice integer, char *buf, size_t cap);

/*
 * Additional notes on the API:
 * - All slices returned point inside the owned buffer held by derx_cert.
 * - The library performs strict DER (no indefinite lengths for certs).
 * - Extension accessors are zero-copy where possible.
 * - Chain verification is structural only (no crypto).
 */


/* Structural chain check: each cert's issuer matches the next cert's subject,
 * every cert is valid at `at_epoch`, and issuers carry CA basic constraints.
 * Does NOT verify cryptographic signatures. */
derx_rc derx_chain_verify(derx_cert *const *chain, size_t n, int64_t at_epoch);

const char *derx_strerror(derx_rc rc);
const char *derx_version_string(void);

int derx_cert_is_self_signed(const derx_cert *c);
size_t derx_cert_total_ext_bytes(const derx_cert *c);
int derx_cert_has_basic_fields(const derx_cert *c);
derx_rc derx_cert_get_subject_cn(const derx_cert *c, char *buf, size_t cap);
size_t derx_cert_san_dns_count(const derx_cert *c);
derx_rc derx_cert_get_first_san_dns(const derx_cert *c, char *buf, size_t cap);

derx_slice derx_cert_tbs_raw(const derx_cert *c);
size_t derx_cert_signature_bitlen(const derx_cert *c);
int derx_cert_version_raw(const derx_cert *c);
derx_rc derx_cert_validate_structure(const derx_cert *c);
size_t derx_cert_issuer_cn(const derx_cert *c, char *buf, size_t cap);
derx_rc derx_cert_get_issuer_cn(const derx_cert *c, char *buf, size_t cap);
int derx_cert_path_len_constraint(const derx_cert *c);
size_t derx_cert_extension_count(const derx_cert *c);
size_t derx_walk_elements(const uint8_t *p, const uint8_t *end, int depth, size_t *total);
int derx_enough_bytes(const uint8_t *p, const uint8_t *end, size_t need);

derx_rc derx_cert_check_validity(const derx_cert *c, int64_t now);
size_t derx_cert_get_san_dns(const derx_cert *c, char dns[][128], size_t max);
size_t derx_name_constraints_permitted_count(const derx_name_constraints *nc);
int derx_has_critical_ext(const derx_cert *c, const char *oid);
int derx_max_depth(const uint8_t *p, const uint8_t *end, int current);

derx_rc derx_cert_get_summary(const derx_cert *c, char *subject, size_t subj_cap, char *issuer, size_t iss_cap, int *version, int *is_ca);
void derx_list_all_extensions(const derx_cert *c);
derx_rc derx_cert_get_interesting_fields(const derx_cert *c, int *version, int *is_self_signed, size_t *ext_bytes, size_t *san_count);




#ifdef __cplusplus
}
#endif

#endif /* DERX509_H */
