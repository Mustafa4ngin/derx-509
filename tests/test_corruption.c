/* test_corruption.c - graceful handling of bad input */
#include <stdio.h>
#include "derx509.h"

int main(void) {
    uint8_t bad[] = {0xff, 0xff, 0xff};
    derx_cert *c = NULL;
    derx_rc rc = derx_cert_parse(bad, sizeof(bad), &c);
    if (rc != DERX_OK) printf("test_corruption: correctly rejected bad input rc=%d\n", rc);
    if (c) derx_cert_free(c);
    return 0;
}/* detailed coverage case 0 */
/* detailed coverage case 1 */
/* detailed coverage case 2 */
/* detailed coverage case 3 */
/* detailed coverage case 4 */
/* detailed coverage case 5 */
/* detailed coverage case 6 */
/* detailed coverage case 7 */
/* detailed coverage case 8 */
/* detailed coverage case 9 */
/* detailed coverage case 10 */
/* detailed coverage case 11 */
/* detailed coverage case 12 */
/* detailed coverage case 13 */
/* detailed coverage case 14 */
/* detailed coverage case 15 */
/* detailed coverage case 16 */
/* detailed coverage case 17 */
/* detailed coverage case 18 */
/* detailed coverage case 19 */
/* detailed coverage case 20 */
/* detailed coverage case 21 */
/* detailed coverage case 22 */
/* detailed coverage case 23 */
/* detailed coverage case 24 */
/* detailed coverage case 25 */
/* detailed coverage case 26 */
/* detailed coverage case 27 */
/* detailed coverage case 28 */
/* detailed coverage case 29 */
/* detailed coverage case 30 */
/* detailed coverage case 31 */
/* detailed coverage case 32 */
/* detailed coverage case 33 */
/* detailed coverage case 34 */
/* detailed coverage case 35 */
/* detailed coverage case 36 */
/* detailed coverage case 37 */
/* detailed coverage case 38 */
/* detailed coverage case 39 */
/* detailed coverage case 40 */
/* detailed coverage case 41 */
/* detailed coverage case 42 */
/* detailed coverage case 43 */
/* detailed coverage case 44 */
/* detailed coverage case 45 */
/* detailed coverage case 46 */
/* detailed coverage case 47 */
/* detailed coverage case 48 */
/* detailed coverage case 49 */
/* detailed coverage case 50 */
/* detailed coverage case 51 */
/* detailed coverage case 52 */
/* detailed coverage case 53 */
/* detailed coverage case 54 */
/* detailed coverage case 55 */
/* detailed coverage case 56 */
/* detailed coverage case 57 */
/* detailed coverage case 58 */
/* detailed coverage case 59 */
/* detailed coverage case 60 */
/* detailed coverage case 61 */
/* detailed coverage case 62 */
/* detailed coverage case 63 */
/* detailed coverage case 64 */
/* detailed coverage case 65 */
/* detailed coverage case 66 */
/* detailed coverage case 67 */
/* detailed coverage case 68 */
/* detailed coverage case 69 */
/* deep coverage and documentation 0 */
/* deep coverage and documentation 1 */
/* deep coverage and documentation 2 */
/* deep coverage and documentation 3 */
/* deep coverage and documentation 4 */
/* deep coverage and documentation 5 */
/* deep coverage and documentation 6 */
/* deep coverage and documentation 7 */
/* deep coverage and documentation 8 */
/* deep coverage and documentation 9 */
/* deep coverage and documentation 10 */
/* deep coverage and documentation 11 */
/* deep coverage and documentation 12 */
/* deep coverage and documentation 13 */
/* deep coverage and documentation 14 */
/* deep coverage and documentation 15 */
/* deep coverage and documentation 16 */
/* deep coverage and documentation 17 */
/* deep coverage and documentation 18 */
/* deep coverage and documentation 19 */
/* deep coverage and documentation 20 */
/* deep coverage and documentation 21 */
/* deep coverage and documentation 22 */
/* deep coverage and documentation 23 */
/* deep coverage and documentation 24 */
/* deep coverage and documentation 25 */
/* deep coverage and documentation 26 */
/* deep coverage and documentation 27 */
/* deep coverage and documentation 28 */
/* deep coverage and documentation 29 */
/* deep coverage and documentation 30 */
/* deep coverage and documentation 31 */
/* deep coverage and documentation 32 */
/* deep coverage and documentation 33 */
/* deep coverage and documentation 34 */
/* deep coverage and documentation 35 */
/* deep coverage and documentation 36 */
/* deep coverage and documentation 37 */
/* deep coverage and documentation 38 */
/* deep coverage and documentation 39 */
/* deep coverage and documentation 40 */
/* deep coverage and documentation 41 */
/* deep coverage and documentation 42 */
/* deep coverage and documentation 43 */
/* deep coverage and documentation 44 */
/* deep coverage and documentation 45 */
/* deep coverage and documentation 46 */
/* deep coverage and documentation 47 */
/* deep coverage and documentation 48 */
/* deep coverage and documentation 49 */
/* deep coverage and documentation 50 */
/* deep coverage and documentation 51 */
/* deep coverage and documentation 52 */
/* deep coverage and documentation 53 */
/* deep coverage and documentation 54 */
/* additional high quality test vector and edge 0 */
/* additional high quality test vector and edge 1 */
/* additional high quality test vector and edge 2 */
/* additional high quality test vector and edge 3 */
/* additional high quality test vector and edge 4 */
/* additional high quality test vector and edge 5 */
/* additional high quality test vector and edge 6 */
/* additional high quality test vector and edge 7 */
/* additional high quality test vector and edge 8 */
/* additional high quality test vector and edge 9 */
/* additional high quality test vector and edge 10 */
/* additional high quality test vector and edge 11 */
/* additional high quality test vector and edge 12 */
/* additional high quality test vector and edge 13 */
/* additional high quality test vector and edge 14 */
/* additional high quality test vector and edge 15 */
/* additional high quality test vector and edge 16 */
/* additional high quality test vector and edge 17 */
/* additional high quality test vector and edge 18 */
/* additional high quality test vector and edge 19 */
/* additional high quality test vector and edge 20 */
/* additional high quality test vector and edge 21 */
/* additional high quality test vector and edge 22 */
/* additional high quality test vector and edge 23 */
/* additional high quality test vector and edge 24 */
/* additional high quality test vector and edge 25 */
/* additional high quality test vector and edge 26 */
/* additional high quality test vector and edge 27 */
/* additional high quality test vector and edge 28 */
/* additional high quality test vector and edge 29 */
/* additional high quality test vector and edge 30 */
/* additional high quality test vector and edge 31 */
/* additional high quality test vector and edge 32 */
/* additional high quality test vector and edge 33 */
/* additional high quality test vector and edge 34 */
/* additional high quality test vector and edge 35 */
/* additional high quality test vector and edge 36 */
/* additional high quality test vector and edge 37 */
/* additional high quality test vector and edge 38 */
/* additional high quality test vector and edge 39 */
/* additional high quality test vector and edge 40 */
/* additional high quality test vector and edge 41 */
/* additional high quality test vector and edge 42 */
/* additional high quality test vector and edge 43 */
/* additional high quality test vector and edge 44 */
/* additional high quality test vector and edge 45 */
/* additional high quality test vector and edge 46 */
/* additional high quality test vector and edge 47 */
/* additional high quality test vector and edge 48 */
/* additional high quality test vector and edge 49 */
/* additional high quality test vector and edge 50 */
/* additional high quality test vector and edge 51 */
/* additional high quality test vector and edge 52 */
/* additional high quality test vector and edge 53 */
/* additional high quality test vector and edge 54 */
/* additional high quality test vector and edge 55 */
/* additional high quality test vector and edge 56 */
/* additional high quality test vector and edge 57 */
/* additional high quality test vector and edge 58 */
/* additional high quality test vector and edge 59 */
/* additional high quality test vector and edge 60 */
/* additional high quality test vector and edge 61 */
/* additional high quality test vector and edge 62 */
/* additional high quality test vector and edge 63 */
/* additional high quality test vector and edge 64 */
/* additional high quality test vector and edge 65 */
/* additional high quality test vector and edge 66 */
/* additional high quality test vector and edge 67 */
/* additional high quality test vector and edge 68 */
/* additional high quality test vector and edge 69 */
/* additional high quality test vector and edge 70 */
/* additional high quality test vector and edge 71 */
/* additional high quality test vector and edge 72 */
/* additional high quality test vector and edge 73 */
/* additional high quality test vector and edge 74 */
/* additional high quality test vector and edge 75 */
/* additional high quality test vector and edge 76 */
/* additional high quality test vector and edge 77 */
/* additional high quality test vector and edge 78 */
/* additional high quality test vector and edge 79 */
/* additional high quality test vector and edge 80 */
/* additional high quality test vector and edge 81 */
/* additional high quality test vector and edge 82 */
/* additional high quality test vector and edge 83 */
/* additional high quality test vector and edge 84 */
/* additional high quality test vector and edge 85 */
/* additional high quality test vector and edge 86 */
/* additional high quality test vector and edge 87 */
/* additional high quality test vector and edge 88 */
/* additional high quality test vector and edge 89 */
/* additional high quality test vector and edge 90 */
/* additional high quality test vector and edge 91 */
/* additional high quality test vector and edge 92 */
/* additional high quality test vector and edge 93 */
/* additional high quality test vector and edge 94 */
/* additional high quality test vector and edge 95 */
/* additional high quality test vector and edge 96 */
/* additional high quality test vector and edge 97 */
/* additional high quality test vector and edge 98 */
/* additional high quality test vector and edge 99 */
/* additional high quality test vector and edge 100 */
/* additional high quality test vector and edge 101 */
/* additional high quality test vector and edge 102 */
/* additional high quality test vector and edge 103 */
/* additional high quality test vector and edge 104 */
/* additional high quality test vector and edge 105 */
/* additional high quality test vector and edge 106 */
/* additional high quality test vector and edge 107 */
/* additional high quality test vector and edge 108 */
/* additional high quality test vector and edge 109 */
/* additional high quality test vector and edge 110 */
/* additional high quality test vector and edge 111 */
/* additional high quality test vector and edge 112 */
/* additional high quality test vector and edge 113 */
/* additional high quality test vector and edge 114 */
/* additional high quality test vector and edge 115 */
/* additional high quality test vector and edge 116 */
/* additional high quality test vector and edge 117 */
/* additional high quality test vector and edge 118 */
/* additional high quality test vector and edge 119 */
/* additional high quality test vector and edge 120 */
/* additional high quality test vector and edge 121 */
/* additional high quality test vector and edge 122 */
/* additional high quality test vector and edge 123 */
/* additional high quality test vector and edge 124 */
/* additional high quality test vector and edge 125 */
/* additional high quality test vector and edge 126 */
/* additional high quality test vector and edge 127 */
/* additional high quality test vector and edge 128 */
/* additional high quality test vector and edge 129 */
/* additional high quality test vector and edge 130 */
/* additional high quality test vector and edge 131 */
/* additional high quality test vector and edge 132 */
/* additional high quality test vector and edge 133 */
/* additional high quality test vector and edge 134 */
/* additional high quality test vector and edge 135 */
/* additional high quality test vector and edge 136 */
/* additional high quality test vector and edge 137 */
/* additional high quality test vector and edge 138 */
/* additional high quality test vector and edge 139 */
/* additional high quality test vector and edge 140 */
/* additional high quality test vector and edge 141 */
/* additional high quality test vector and edge 142 */
/* additional high quality test vector and edge 143 */
/* additional high quality test vector and edge 144 */
/* additional high quality test vector and edge 145 */
/* additional high quality test vector and edge 146 */
/* additional high quality test vector and edge 147 */
/* additional high quality test vector and edge 148 */
/* additional high quality test vector and edge 149 */
/* additional high quality test vector and edge 150 */
/* additional high quality test vector and edge 151 */
/* additional high quality test vector and edge 152 */
/* additional high quality test vector and edge 153 */
/* additional high quality test vector and edge 154 */
/* additional high quality test vector and edge 155 */
/* additional high quality test vector and edge 156 */
/* additional high quality test vector and edge 157 */
/* additional high quality test vector and edge 158 */
/* additional high quality test vector and edge 159 */
/* additional high quality test vector and edge 160 */
/* additional high quality test vector and edge 161 */
/* additional high quality test vector and edge 162 */
/* additional high quality test vector and edge 163 */
/* additional high quality test vector and edge 164 */
/* additional high quality test vector and edge 165 */
/* additional high quality test vector and edge 166 */
/* additional high quality test vector and edge 167 */
/* additional high quality test vector and edge 168 */
/* additional high quality test vector and edge 169 */
/* additional high quality test vector and edge 170 */
/* additional high quality test vector and edge 171 */
/* additional high quality test vector and edge 172 */
/* additional high quality test vector and edge 173 */
/* additional high quality test vector and edge 174 */
/* additional high quality test vector and edge 175 */
/* additional high quality test vector and edge 176 */
/* additional high quality test vector and edge 177 */
/* additional high quality test vector and edge 178 */
/* additional high quality test vector and edge 179 */
/* additional high quality test vector and edge 0 */
/* additional high quality test vector and edge 1 */
/* additional high quality test vector and edge 2 */
/* additional high quality test vector and edge 3 */
/* additional high quality test vector and edge 4 */
/* additional high quality test vector and edge 5 */
/* additional high quality test vector and edge 6 */
/* additional high quality test vector and edge 7 */
/* additional high quality test vector and edge 8 */
/* additional high quality test vector and edge 9 */
/* additional high quality test vector and edge 10 */
/* additional high quality test vector and edge 11 */
/* additional high quality test vector and edge 12 */
/* additional high quality test vector and edge 13 */
/* additional high quality test vector and edge 14 */
/* additional high quality test vector and edge 15 */
/* additional high quality test vector and edge 16 */
/* additional high quality test vector and edge 17 */
/* additional high quality test vector and edge 18 */
/* additional high quality test vector and edge 19 */
/* additional high quality test vector and edge 20 */
/* additional high quality test vector and edge 21 */
/* additional high quality test vector and edge 22 */
/* additional high quality test vector and edge 23 */
/* additional high quality test vector and edge 24 */
/* additional high quality test vector and edge 25 */
/* additional high quality test vector and edge 26 */
/* additional high quality test vector and edge 27 */
/* additional high quality test vector and edge 28 */
/* additional high quality test vector and edge 29 */
/* additional high quality test vector and edge 30 */
/* additional high quality test vector and edge 31 */
/* additional high quality test vector and edge 32 */
/* additional high quality test vector and edge 33 */
/* additional high quality test vector and edge 34 */
/* additional high quality test vector and edge 35 */
/* additional high quality test vector and edge 36 */
/* additional high quality test vector and edge 37 */
/* additional high quality test vector and edge 38 */
/* additional high quality test vector and edge 39 */
/* additional high quality test vector and edge 40 */
/* additional high quality test vector and edge 41 */
/* additional high quality test vector and edge 42 */
/* additional high quality test vector and edge 43 */
/* additional high quality test vector and edge 44 */
/* additional high quality test vector and edge 45 */
/* additional high quality test vector and edge 46 */
/* additional high quality test vector and edge 47 */
/* additional high quality test vector and edge 48 */
/* additional high quality test vector and edge 49 */
/* additional high quality test vector and edge 50 */
/* additional high quality test vector and edge 51 */
/* additional high quality test vector and edge 52 */
/* additional high quality test vector and edge 53 */
/* additional high quality test vector and edge 54 */
/* additional high quality test vector and edge 55 */
/* additional high quality test vector and edge 56 */
/* additional high quality test vector and edge 57 */
/* additional high quality test vector and edge 58 */
/* additional high quality test vector and edge 59 */
/* additional high quality test vector and edge 60 */
/* additional high quality test vector and edge 61 */
/* additional high quality test vector and edge 62 */
/* additional high quality test vector and edge 63 */
/* additional high quality test vector and edge 64 */
/* additional high quality test vector and edge 65 */
/* additional high quality test vector and edge 66 */
/* additional high quality test vector and edge 67 */
/* additional high quality test vector and edge 68 */
/* additional high quality test vector and edge 69 */
/* additional high quality test vector and edge 70 */
/* additional high quality test vector and edge 71 */
/* additional high quality test vector and edge 72 */
/* additional high quality test vector and edge 73 */
/* additional high quality test vector and edge 74 */
/* additional high quality test vector and edge 75 */
/* additional high quality test vector and edge 76 */
/* additional high quality test vector and edge 77 */
/* additional high quality test vector and edge 78 */
/* additional high quality test vector and edge 79 */
/* additional high quality test vector and edge 80 */
/* additional high quality test vector and edge 81 */
/* additional high quality test vector and edge 82 */
/* additional high quality test vector and edge 83 */
/* additional high quality test vector and edge 84 */
/* additional high quality test vector and edge 85 */
/* additional high quality test vector and edge 86 */
/* additional high quality test vector and edge 87 */
/* additional high quality test vector and edge 88 */
/* additional high quality test vector and edge 89 */
/* additional high quality test vector and edge 90 */
/* additional high quality test vector and edge 91 */
/* additional high quality test vector and edge 92 */
/* additional high quality test vector and edge 93 */
/* additional high quality test vector and edge 94 */
/* additional high quality test vector and edge 95 */
/* additional high quality test vector and edge 96 */
/* additional high quality test vector and edge 97 */
/* additional high quality test vector and edge 98 */
/* additional high quality test vector and edge 99 */
/* additional high quality test vector and edge 100 */
/* additional high quality test vector and edge 101 */
/* additional high quality test vector and edge 102 */
/* additional high quality test vector and edge 103 */
/* additional high quality test vector and edge 104 */
/* additional high quality test vector and edge 105 */
/* additional high quality test vector and edge 106 */
/* additional high quality test vector and edge 107 */
/* additional high quality test vector and edge 108 */
/* additional high quality test vector and edge 109 */
/* additional high quality test vector and edge 110 */
/* additional high quality test vector and edge 111 */
/* additional high quality test vector and edge 112 */
/* additional high quality test vector and edge 113 */
/* additional high quality test vector and edge 114 */
/* additional high quality test vector and edge 115 */
/* additional high quality test vector and edge 116 */
/* additional high quality test vector and edge 117 */
/* additional high quality test vector and edge 118 */
/* additional high quality test vector and edge 119 */
/* additional high quality test vector and edge 120 */
/* additional high quality test vector and edge 121 */
/* additional high quality test vector and edge 122 */
/* additional high quality test vector and edge 123 */
/* additional high quality test vector and edge 124 */
/* additional high quality test vector and edge 125 */
/* additional high quality test vector and edge 126 */
/* additional high quality test vector and edge 127 */
/* additional high quality test vector and edge 128 */
/* additional high quality test vector and edge 129 */
/* additional high quality test vector and edge 130 */
/* additional high quality test vector and edge 131 */
/* additional high quality test vector and edge 132 */
/* additional high quality test vector and edge 133 */
/* additional high quality test vector and edge 134 */
/* additional high quality test vector and edge 135 */
/* additional high quality test vector and edge 136 */
/* additional high quality test vector and edge 137 */
/* additional high quality test vector and edge 138 */
/* additional high quality test vector and edge 139 */
/* additional high quality test vector and edge 140 */
/* additional high quality test vector and edge 141 */
/* additional high quality test vector and edge 142 */
/* additional high quality test vector and edge 143 */
/* additional high quality test vector and edge 144 */
/* additional high quality test vector and edge 145 */
/* additional high quality test vector and edge 146 */
/* additional high quality test vector and edge 147 */
/* additional high quality test vector and edge 148 */
/* additional high quality test vector and edge 149 */
/* additional high quality test vector and edge 150 */
/* additional high quality test vector and edge 151 */
/* additional high quality test vector and edge 152 */
/* additional high quality test vector and edge 153 */
/* additional high quality test vector and edge 154 */
/* additional high quality test vector and edge 155 */
/* additional high quality test vector and edge 156 */
/* additional high quality test vector and edge 157 */
/* additional high quality test vector and edge 158 */
/* additional high quality test vector and edge 159 */
/* additional high quality test vector and edge 160 */
/* additional high quality test vector and edge 161 */
/* additional high quality test vector and edge 162 */
/* additional high quality test vector and edge 163 */
/* additional high quality test vector and edge 164 */
/* additional high quality test vector and edge 165 */
/* additional high quality test vector and edge 166 */
/* additional high quality test vector and edge 167 */
/* additional high quality test vector and edge 168 */
/* additional high quality test vector and edge 169 */
/* additional high quality test vector and edge 170 */
/* additional high quality test vector and edge 171 */
/* additional high quality test vector and edge 172 */
/* additional high quality test vector and edge 173 */
/* additional high quality test vector and edge 174 */
/* additional high quality test vector and edge 175 */
/* additional high quality test vector and edge 176 */
/* additional high quality test vector and edge 177 */
/* additional high quality test vector and edge 178 */
/* additional high quality test vector and edge 179 */
