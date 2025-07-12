# derx509 — design & format notes

derx509 is a small, dependency-free ASN.1 DER decoder and X.509 v3 certificate
parser written in portable C11. It is meant to be an auditable, embeddable
alternative to the certificate-parsing corners of large TLS stacks: read a DER
or PEM certificate, expose its fields and extensions, and do structural chain
checks — without pulling in a full crypto library. (Signature verification is
left pluggable; derx509 parses and structurally validates, it does not do the
public-key math.)

## Scope

- **DER** (Distinguished Encoding Rules), definite-length only. Indefinite
  lengths and most BER-only constructs are rejected as malformed — DER is the
  encoding certificates actually use.
- **X.509 v1/v2/v3** certificates: the `Certificate`/`TBSCertificate` structure,
  names, validity, public-key info, and the common v3 extensions.
- **PEM** envelope decode (base64 between `-----BEGIN/END-----`).

## DER primitives

Every value is a TLV triple:

```
Tag        1+ bytes   class(2 bits) | constructed(1 bit) | number(5 bits);
                      number 0x1F => high-tag form, base-128 continuation bytes
Length     1+ bytes   short form (0..127) or long form (0x80|n then n bytes);
                      0x80 (indefinite) is rejected
Value      `length` bytes
```

The decoder (`src/der.c`) walks a `[p,end)` window, never reads past `end`,
bounds the tag-number and length byte counts, caps nesting depth, and returns a
`derx_tlv` whose `content` slice points into the original buffer (zero-copy).

Universal tags used: BOOLEAN(1) INTEGER(2) BIT STRING(3) OCTET STRING(4) NULL(5)
OBJECT IDENTIFIER(6) UTF8String(12) SEQUENCE(16) SET(17) PrintableString(19)
IA5String(22) UTCTime(23) GeneralizedTime(24).

## X.509 structure parsed

```
Certificate  ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
TBSCertificate ::= SEQUENCE {
    version        [0] EXPLICIT INTEGER DEFAULT v1,
    serialNumber       INTEGER,
    signature          AlgorithmIdentifier,
    issuer             Name,
    validity           SEQUENCE { notBefore Time, notAfter Time },
    subject            Name,
    subjectPublicKeyInfo SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING },
    extensions     [3] EXPLICIT SEQUENCE OF Extension OPTIONAL }
Name ::= SEQUENCE OF RelativeDistinguishedName        -- RDNSequence
RelativeDistinguishedName ::= SET OF AttributeTypeAndValue { type OID, value ANY }
Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
```

Convenience parsers exist for: BasicConstraints, KeyUsage, ExtendedKeyUsage,
SubjectAltName, AuthorityKeyIdentifier, SubjectKeyIdentifier.

`derx509` keeps one heap copy of the input DER and stores all parsed fields as
slices into that copy, so accessors are pointer-stable for the cert's lifetime.

## Module map

| file        | responsibility                                          |
|-------------|---------------------------------------------------------|
| `util.c`    | error strings, hex, small buffer/dup helpers            |
| `der.c`     | DER TLV decoder + typed readers (the fuzz core)         |
| `oid.c`     | OID encode/decode (dotted form), known-OID table        |
| `bignum.c`  | arbitrary-length INTEGER (serial numbers) as bytes/hex  |
| `time.c`    | UTCTime / GeneralizedTime parsing to broken-down + epoch|
| `name.c`    | RDNSequence (Distinguished Name) parse + RFC4514 render  |
| `ext.c`     | extension iteration + typed extension parsers           |
| `x509.c`    | top-level certificate / TBS parser, accessors           |
| `pem.c`     | PEM (base64) envelope decode                            |
| `chain.c`   | structural chain verification (issuer/subject/validity) |

## Fuzzing

Harnesses feed raw bytes (no temp files): `der_fuzzer` (TLV decoder),
`x509_fuzzer` (full certificate parse + every accessor + extensions),
`pem_fuzzer` (PEM decode then parse). Seeds are real certificates.
