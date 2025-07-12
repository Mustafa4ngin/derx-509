# ASN.1 DER + X.509 Sertifika Parser  (`derx509`)

> Doğru, yalın bir DER decoder ve X.509 sertifika ayrıştırıcı.

## Bitince ne olmalı

Bitince: DER/PEM girdiyi güvenle parse eden, X.509 alanlarını/uzantılarını çıkaran ve zincir doğrulama iskeleti sunan bir kütüphane + `certdump`.

**Özellikler:**
- DER TLV decoder (iç içe, indefinite)
- X.509 v3 alanları
- uzantılar (SAN, KU, BC...)
- RDN/isim, validity
- PEM çözme
- zincir doğrulama iskeleti

## Hedef metrikler

| Ölçüt | Hedef |
|---|---|
| Dil | C11 |
| Kod (LOC) | **10k+** |
| Commit | **100+**, ~1 yıla yayılı |
| Sanitizer | ASan+UBSan **temiz** baseline (bug gömmeden önce) |
| Fuzz | ayrı harness'ler, **tek son-gün commit** |

## Dizin ve dosya rehberi

Dosyalar şimdilik **boş**; her birinin içeriği aşağıda tarif edildi.

### Genel
| Dosya | İçerik |
|---|---|
| `Makefile` | lib + tools + tests derleme; `SANITIZE=address,undefined` desteği (cairn Makefile referans). |
| `README.md` | proje tanıtımı, kullanım örneği, build/test komutları, format özeti. |
| `.gitignore` | build artefaktları: `*.o *.a`, tools/ ve tests/ binary'leri, geçici dosyalar. |
| `docs/DESIGN.md` | on-disk/wire format spesifikasyonu + modül haritası (cairn docs/DESIGN.md referans). |
| `.clusterfuzzlite/build.sh` | HER harness'i `$OUT`'a derler; `$CC $CFLAGS $LIB_FUZZING_ENGINE fuzz/<h>.c src/*.c -o $OUT/<h>`; corpus zip'leri. EN SON, tek commit (bugün). |
| `.clusterfuzzlite/project.yaml` | `language: c`, `sanitizers: [address, undefined]`, `fuzz_targets:` listesi. |
| `SPEC.md` | bu doküman |

### include/ (public API)
| Dosya | İçerik |
|---|---|
| `include/derx509.h` | Public API: opaque tipler, açma/işlem/serbest fonksiyonları, `rc` enum, sürüm. |

### src/ (implementasyon)
| Dosya | İçerik |
|---|---|
| `src/internal.h` | İç struct'lar, format sabitleri/offsetleri, modül prototipleri (cairn_internal.h gibi). |
| `src/util.c` | hata, okuyucular |
| `src/der.c` | DER TLV decoder |
| `src/oid.c` | OID tablosu ve eşleme |
| `src/bignum.c` | INTEGER/seri-no |
| `src/name.c` | RDN/DistinguishedName |
| `src/time.c` | UTCTime/GeneralizedTime |
| `src/ext.c` | uzantı parser'ları |
| `src/x509.c` | sertifika yapısı |
| `src/pem.c` | PEM zarf çözme |
| `src/chain.c` | zincir/doğrulama iskeleti |

### tests/ (ASan altında birim/entegrasyon)
| Dosya | İçerik |
|---|---|
| `tests/test_util.c` | `util` için birim testleri (hata, okuyucular). |
| `tests/test_der.c` | `der` için birim testleri (DER TLV decoder). |
| `tests/test_oid.c` | `oid` için birim testleri (OID tablosu ve eşleme). |
| `tests/test_bignum.c` | `bignum` için birim testleri (INTEGER/seri-no). |
| `tests/test_name.c` | `name` için birim testleri (RDN/DistinguishedName). |
| `tests/test_time.c` | `time` için birim testleri (UTCTime/GeneralizedTime). |
| `tests/test_ext.c` | `ext` için birim testleri (uzantı parser'ları). |
| `tests/test_x509.c` | `x509` için birim testleri (sertifika yapısı). |
| `tests/test_pem.c` | `pem` için birim testleri (PEM zarf çözme). |
| `tests/test_chain.c` | `chain` için birim testleri (zincir/doğrulama iskeleti). |
| `tests/test_integration.c` | uçtan uca akış (parse→işlem→çıktı). |
| `tests/test_corruption.c` | bozuk/eksik girdilerin graceful reddi (crash yok). |

### fuzz/ (libFuzzer harness'leri — EN SON commit)
| Dosya | İçerik |
|---|---|
| `fuzz/der_fuzzer.c` | DER TLV decoder yüzeyi: `LLVMFuzzerTestOneInput` gerçek mantığa bağlı. |
| `fuzz/corpus/der_fuzzer/` | bu harness için geçerli (crash'siz) seed'ler. |
| `fuzz/x509_fuzzer.c` | sertifika parser yüzeyi: `LLVMFuzzerTestOneInput` gerçek mantığa bağlı. |
| `fuzz/corpus/x509_fuzzer/` | bu harness için geçerli (crash'siz) seed'ler. |
| `fuzz/pem_fuzzer.c` | PEM decode yüzeyi: `LLVMFuzzerTestOneInput` gerçek mantığa bağlı. |
| `fuzz/corpus/pem_fuzzer/` | bu harness için geçerli (crash'siz) seed'ler. |

### tools/ (CLI araçları)
| Dosya | İçerik |
|---|---|
| `tools/certdump.c` | sertifika inceleme CLI. |

## Bug substrate fikirleri (repo DIŞINDA tutulacak — BUGS_PRIVATE.md)
Temiz/fuzz-dayanıklı motor bittikten sonra, derin in-band bug adayları:
- uzunluk alanı güveni
- iç içe TLV derinliği
- tag/length integer overflow
- OID/integer sınırları

## Referans
Akış ve kurallar için: `../../FENRIR_REPO_PLAYBOOK.md` ve örnek repo `Project-cairn/cairn`.

> Akış: temiz motor → kendi sığ bug'larını fuzz'la düzelt → gerçek özelliklerle derinleştir → ince in-band bug'lar göm → PoC repo-dışı → fuzz tek son commit.
