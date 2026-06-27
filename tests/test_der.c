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
    test_more_all_der();

    if (failures == 0) {
        printf("test_der: all tests passed\n");
        return 0;
    }
    printf("test_der: %d failures\n", failures);
    return 1;
}

/* Additional substantial test cases for der module */

static void test_more_tlv(void) {
    uint8_t d1[] = {0x02,0x01,0x7f};
    const uint8_t *p = d1; derx_tlv t;
    CHECK(derx_tlv_next(&p,d1+sizeof d1,&t)==DERX_OK && t.tag==2);
    uint8_t d2[] = {0x04,0x02,0xaa,0xbb};
    p = d2; CHECK(derx_tlv_next(&p,d2+4,&t)==DERX_OK && t.content.len==2);
}

static void test_more_read(void) {
    uint8_t b[]={0x01,0x01,0x00};
    bool bv=false; CHECK(derx_read_bool((derx_slice){b+2,1},&bv)==DERX_OK && !bv);
    uint8_t i[]={0x02,0x02,0x01,0x00};
    uint64_t v=0; CHECK(derx_read_uint((derx_slice){i+2,2},&v)==DERX_OK && v==256);
}

static void test_more_helpers(void) {
    uint8_t s[] = {0x30,0x03,0x01,0x01,0xff};
    CHECK(derx_count_toplevel(s,sizeof s) == 1);
    CHECK(derx_der_len(s, sizeof s) > 0);
    CHECK(derx_is_valid_tag(0x10));
    CHECK(derx_byte_is_print('A'));
    CHECK(!derx_byte_is_print(0));
}

static void test_more_string(void) {
    uint8_t u[] = {0x0c,0x03,'a','b','c'};
    char out[8]; size_t l = derx_read_string((derx_slice){u+2,3}, DER_UTF8STRING, out, sizeof out);
    CHECK(l==3);
    CHECK(derx_is_utf8_string((derx_slice){u+2,3}));
}

void test_more_all_der(void) {
    test_more_tlv();
    test_more_read();
    test_more_helpers();
    test_more_string();
}

int main_more(void) { /* extra entry for coverage */
    test_more_all_der();
    return 0;
}

static void test_q1(void){ uint8_t d[]={0x30,0x00}; const uint8_t*p=d; derx_tlv t; CHECK(derx_tlv_next(&p,d+2,&t)==DERX_OK); }
static void test_q2(void){ CHECK(derx_count_toplevel(NULL,0)==0); }
static void test_q3(void){ CHECK(derx_is_valid_tag(0x11)); }
static void test_q4(void){ uint8_t d[]={0x02,0x01,0x2a}; CHECK(derx_der_len(d,3)>0); }
static void test_q5(void){ CHECK(derx_byte_is_print('Z')); CHECK(!derx_byte_is_print(1)); }
static void test_q6(void){ uint8_t d[]={0x0c,0x01,'x'}; char o[2]; derx_read_string((derx_slice){d+2,1},0x0c,o,2); CHECK(o[0]=='x'); }
void test_more_q(void){ test_q1();test_q2();test_q3();test_q4();test_q5();test_q6(); }
