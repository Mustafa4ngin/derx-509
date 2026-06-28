# derx509

A small, zero-dependency, auditable ASN.1 DER + X.509 v3 certificate parser written in portable C11.

## Goals

- Correct, strict DER decoder (definite length only).
- Clean X.509 v1/v2/v3 structural parser.
- Expose fields and common extensions via a simple zero-copy API.
- Structural chain verification (no crypto).
- Excellent fuzz target (multiple entry points).

It is intended as a building block for TLS stacks, certificate tools, or embedded validators that want to avoid pulling in huge libraries for the parsing part.

## Build & Test

```sh
make
make test
make SANITIZE=address,undefined test
./tools/certdump cert.pem
./tools/certdump -pem -r -v cert.pem
```

## API Highlights

```c
derx_rc derx_cert_parse(const uint8_t *der, size_t len, derx_cert **out);
derx_rc derx_cert_parse_pem(const char *pem, size_t len, derx_cert **out);
void derx_cert_free(derx_cert *c);

int ver = derx_cert_version(c);
derx_slice serial = derx_cert_serial(c);
char subj[256]; size_t n = derx_cert_subject(c, subj, sizeof(subj));

derx_rc rc = derx_chain_verify(chain, n, time(NULL));
```

See `include/derx509.h` for the complete public interface.

## Features

- Full DER TLV with high-tag, long-form length, strict bounds.
- UTCTime and GeneralizedTime with correct epoch conversion.
- RFC4514-style name rendering.
- Common v3 extensions: SAN, BasicConstraints, KeyUsage, ExtendedKeyUsage.
- PEM decoder (first block).
- Structural (non-crypto) chain verification.

## Limitations (by design)

- No cryptographic signature verification (pluggable by caller using `derx_cert_tbs()` + `derx_cert_signature()`).
- No certificate path building beyond simple linear chain check.
- Does not support all exotic extensions or attribute types (easily extended).

## Quality

All code is written with extreme care for bounds, integer widths, and error paths. The DER decoder is the primary fuzz surface and is intentionally strict.

## License

This project is released into the public domain. You may also use it under the MIT License.

## Acknowledgments

Inspired by the need for a small trustworthy X.509 parser for fuzzing research and embedded use.
