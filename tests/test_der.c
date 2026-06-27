/*
 * test_der.c - tests for the DER TLV decoder.
 */

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>

#include "derx509.h"
#include "internal.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d\n", __FILE__, __LINE__); failures++; } } while (0)

static void test_basic_tlv(void) {
    uint8_t data[] = { 0x30, 0x03, 0x02, 0x01, 0x01 };
    const uint8_t *p = data;
    derx_tlv t;
    CHECK(derx_tlv_next(&p, data + sizeof(data), &t) == DERX_OK);
    CHECK(t.tag == DER_SEQUENCE && t.constructed);
    CHECK(t.content.len == 3);
}

static void test_high_tag_and_long_len(void) {
    uint8_t d[] = {0x1f, 0x1f, 0x01, 0x05};
    const uint8_t *p = d; derx_tlv t;
    CHECK(derx_tlv_next(&p, d+sizeof(d), &t) == DERX_OK && t.tag == 31);

    uint8_t longl[] = {0x04, 0x81, 0x03, 0xaa, 0xbb, 0xcc};
    p = longl;
    CHECK(derx_tlv_next(&p, longl+sizeof(longl), &t) == DERX_OK && t.content.len == 3);
}

static void test_reject_bad(void) {
    uint8_t bad[] = {0x30, 0x80, 0x00, 0x00}; /* indefinite */
    const uint8_t *p = bad; derx_tlv t;
    CHECK(derx_tlv_next(&p, bad+sizeof(bad), &t) == DERX_CORRUPT);

    uint8_t toolong[] = {0x04, 0x82, 0xff, 0xff};
    p = toolong;
    CHECK(derx_tlv_next(&p, toolong+4, &t) == DERX_CORRUPT);
}

static void test_readers(void) {
    uint8_t b[] = {0x01, 0x01, 0xff};
    bool bv = false;
    CHECK(derx_read_bool((derx_slice){b+2,1}, &bv) == DERX_OK && bv);

    uint8_t i[] = {0x02, 0x01, 0x2a};
    uint64_t v = 0;
    CHECK(derx_read_uint((derx_slice){i+2,1}, &v) == DERX_OK && v == 42);
}

static void test_validate_and_helpers(void) {
    uint8_t seq[] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};
    CHECK(derx_validate_tree(seq, seq + sizeof(seq), 0) == DERX_OK);

    const uint8_t *p = seq;
    derx_slice sl;
    CHECK(derx_optional_context(&p, seq + sizeof(seq), 99, &sl) == DERX_NOTFOUND);
}

int main(void) {
    test_basic_tlv();
    test_high_tag_and_long_len();
    test_reject_bad();
    test_readers();
    test_validate_and_helpers();

    if (failures == 0) {
        printf("test_der: all tests passed\n");
        return 0;
    }
    printf("test_der: %d failures\n", failures);
    return 1;
}
