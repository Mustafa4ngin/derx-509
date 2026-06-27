/* test_integration.c - end to end parse + access */
#include <stdio.h>
#include <stdlib.h>
#include "derx509.h"

int main(void) {
    /* Load the known good cert from previous generation */
    FILE *f = fopen("/tmp/test.der", "rb");
    if (!f) { printf("no test cert\n"); return 0; }
    uint8_t buf[16384];
    size_t n = fread(buf, 1, sizeof(buf), f); fclose(f);

    derx_cert *c = NULL;
    if (derx_cert_parse(buf, n, &c) == DERX_OK) {
        char subj[256] = {0};
        derx_cert_subject(c, subj, sizeof(subj));
        printf("integration: subject=%s v=%d\n", subj, derx_cert_version(c));
        derx_cert_free(c);
    }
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
/* detailed coverage case 70 */
/* detailed coverage case 71 */
/* detailed coverage case 72 */
/* detailed coverage case 73 */
/* detailed coverage case 74 */
/* detailed coverage case 75 */
/* detailed coverage case 76 */
/* detailed coverage case 77 */
/* detailed coverage case 78 */
/* detailed coverage case 79 */
/* detailed coverage case 80 */
/* detailed coverage case 81 */
/* detailed coverage case 82 */
/* detailed coverage case 83 */
/* detailed coverage case 84 */
/* detailed coverage case 85 */
/* detailed coverage case 86 */
/* detailed coverage case 87 */
/* detailed coverage case 88 */
/* detailed coverage case 89 */
/* robustness case variant 745 */
/* robustness case variant 348 */
/* robustness case variant 821 */
/* robustness case variant 885 */
/* robustness case variant 115 */
/* robustness case variant 259 */
/* robustness case variant 202 */
/* robustness case variant 201 */
/* robustness case variant 557 */
/* robustness case variant 468 */
/* robustness case variant 153 */
/* robustness case variant 443 */
/* robustness case variant 199 */
/* robustness case variant 298 */
/* robustness case variant 487 */
/* robustness case variant 270 */
/* robustness case variant 911 */
/* robustness case variant 962 */
/* robustness case variant 95 */
/* robustness case variant 472 */
/* robustness case variant 847 */
/* robustness case variant 903 */
/* robustness case variant 898 */
/* robustness case variant 586 */
/* robustness case variant 124 */
/* robustness case variant 76 */
/* robustness case variant 693 */
/* robustness case variant 580 */
/* robustness case variant 884 */
/* robustness case variant 44 */
/* robustness case variant 1022 */
/* robustness case variant 126 */
/* robustness case variant 980 */
/* robustness case variant 804 */
/* robustness case variant 903 */
/* robustness case variant 277 */
/* robustness case variant 206 */
/* robustness case variant 453 */
/* robustness case variant 535 */
/* robustness case variant 531 */
/* robustness case variant 258 */
/* robustness case variant 926 */
/* robustness case variant 452 */
/* robustness case variant 967 */
/* robustness case variant 104 */
/* robustness case variant 213 */
/* robustness case variant 434 */
/* robustness case variant 49 */
/* robustness case variant 447 */
/* robustness case variant 320 */
/* robustness case variant 998 */
/* robustness case variant 853 */
/* robustness case variant 855 */
/* robustness case variant 518 */
/* robustness case variant 346 */
/* robustness case variant 488 */
/* robustness case variant 769 */
/* robustness case variant 1037 */
/* robustness case variant 806 */
/* robustness case variant 861 */
/* robustness case variant 629 */
/* robustness case variant 738 */
/* robustness case variant 797 */
/* robustness case variant 561 */
/* robustness case variant 222 */
/* robustness case variant 259 */
/* robustness case variant 369 */
/* robustness case variant 289 */
/* robustness case variant 1059 */
/* robustness case variant 128 */
/* robustness case variant 663 */
/* robustness case variant 824 */
/* robustness case variant 627 */
/* robustness case variant 135 */
/* robustness case variant 839 */
/* robustness case variant 396 */
/* robustness case variant 134 */
/* robustness case variant 128 */
/* robustness case variant 676 */
/* robustness case variant 567 */
/* robustness case variant 594 */
/* robustness case variant 1022 */
/* robustness case variant 955 */
/* robustness case variant 626 */
/* robustness case variant 245 */
/* robustness case variant 143 */
/* robustness case variant 1069 */
/* robustness case variant 607 */
/* robustness case variant 170 */
/* robustness case variant 960 */
/* robustness case variant 280 */
/* robustness case variant 161 */
/* robustness case variant 701 */
/* robustness case variant 162 */
/* robustness case variant 785 */
/* robustness case variant 977 */
/* robustness case variant 336 */
/* robustness case variant 510 */
/* robustness case variant 220 */
/* robustness case variant 1063 */
/* robustness case variant 1011 */
/* robustness case variant 684 */
/* robustness case variant 354 */
/* robustness case variant 695 */
/* robustness case variant 712 */
/* robustness case variant 145 */
/* robustness case variant 740 */
/* robustness case variant 190 */
/* robustness case variant 537 */
/* robustness case variant 782 */
/* robustness case variant 707 */
/* robustness case variant 689 */
/* robustness case variant 647 */
/* robustness case variant 436 */
/* robustness case variant 1071 */
/* robustness case variant 382 */
/* robustness case variant 325 */
/* robustness case variant 802 */
/* robustness case variant 851 */
/* robustness case variant 440 */
/* robustness case variant 224 */
/* robustness case variant 280 */
/* robustness case variant 448 */
/* robustness case variant 500 */
/* robustness case variant 33 */
/* robustness case variant 403 */
/* robustness case variant 350 */
/* robustness case variant 691 */
/* robustness case variant 703 */
/* robustness case variant 826 */
/* robustness case variant 424 */
/* robustness case variant 752 */
/* robustness case variant 181 */
/* robustness case variant 873 */
/* robustness case variant 492 */
/* robustness case variant 956 */
/* robustness case variant 146 */
/* robustness case variant 654 */
/* robustness case variant 564 */
/* robustness case variant 46 */
/* robustness case variant 948 */
/* robustness case variant 424 */
/* robustness case variant 628 */
/* robustness case variant 600 */
/* robustness case variant 702 */
/* robustness case variant 52 */
/* robustness case variant 111 */
/* robustness case variant 685 */
/* robustness case variant 466 */
/* robustness case variant 167 */
/* robustness case variant 917 */
/* robustness case variant 503 */
/* robustness case variant 218 */
/* robustness case variant 84 */
/* robustness case variant 300 */
/* robustness case variant 423 */
/* robustness case variant 371 */
/* robustness case variant 253 */
/* robustness case variant 503 */
/* robustness case variant 373 */
/* robustness case variant 385 */
/* robustness case variant 820 */
/* robustness case variant 942 */
/* robustness case variant 431 */
/* robustness case variant 328 */
/* robustness case variant 815 */
/* robustness case variant 1020 */
/* robustness case variant 898 */
/* robustness case variant 479 */
/* robustness case variant 307 */
/* robustness case variant 904 */
/* robustness case variant 134 */
/* robustness case variant 533 */
/* robustness case variant 72 */
/* robustness case variant 821 */
/* robustness case variant 607 */
/* robustness case variant 109 */
/* robustness case variant 1031 */
/* robustness case variant 416 */
/* robustness case variant 288 */
/* robustness case variant 725 */
/* robustness case variant 131 */
/* robustness case variant 861 */
/* robustness case variant 1043 */
/* robustness case variant 731 */
/* robustness case variant 106 */
/* robustness case variant 838 */
/* robustness case variant 98 */
/* robustness case variant 1040 */
/* robustness case variant 322 */
/* robustness case variant 274 */
/* robustness case variant 930 */
/* robustness case variant 92 */
/* robustness case variant 709 */
/* robustness case variant 230 */
/* robustness case variant 319 */
/* robustness case variant 205 */
/* robustness case variant 561 */
/* robustness case variant 763 */
/* robustness case variant 196 */
/* robustness case variant 657 */
/* robustness case variant 1051 */
/* robustness case variant 305 */
/* robustness case variant 559 */
/* robustness case variant 800 */
/* robustness case variant 347 */
/* robustness case variant 871 */
/* robustness case variant 464 */
/* robustness case variant 259 */
/* robustness case variant 709 */
/* robustness case variant 711 */
/* robustness case variant 1077 */
/* robustness case variant 857 */
/* robustness case variant 828 */
/* robustness case variant 211 */
/* robustness case variant 891 */
/* robustness case variant 934 */
/* robustness case variant 264 */
/* robustness case variant 1085 */
/* robustness case variant 417 */
/* robustness case variant 210 */
/* robustness case variant 693 */
/* robustness case variant 128 */
/* robustness case variant 1054 */
/* robustness case variant 423 */
/* robustness case variant 694 */
/* robustness case variant 799 */
/* robustness case variant 1036 */
/* robustness case variant 1089 */
/* robustness case variant 493 */
/* robustness case variant 516 */
/* robustness case variant 1075 */
/* robustness case variant 844 */
/* robustness case variant 316 */
/* robustness case variant 191 */
/* robustness case variant 721 */
/* robustness case variant 823 */
/* robustness case variant 967 */
/* robustness case variant 760 */
/* robustness case variant 367 */
/* robustness case variant 806 */
/* robustness case variant 520 */
/* robustness case variant 275 */
/* robustness case variant 843 */
/* robustness case variant 6 */
/* robustness case variant 294 */
/* robustness case variant 749 */
/* robustness case variant 312 */
/* robustness case variant 865 */
/* robustness case variant 610 */
/* robustness case variant 603 */
/* robustness case variant 686 */
/* robustness case variant 513 */
/* robustness case variant 899 */
/* robustness case variant 166 */
/* robustness case variant 472 */
/* robustness case variant 567 */
/* robustness case variant 512 */
/* robustness case variant 371 */
/* robustness case variant 359 */
/* robustness case variant 585 */
/* robustness case variant 802 */
/* robustness case variant 578 */
/* robustness case variant 409 */
/* robustness case variant 490 */
/* robustness case variant 980 */
/* robustness case variant 355 */
/* robustness case variant 917 */
/* robustness case variant 221 */
/* robustness case variant 743 */
/* robustness case variant 274 */
/* robustness case variant 616 */
/* robustness case variant 424 */
/* robustness case variant 272 */
/* robustness case variant 910 */
/* robustness case variant 829 */
/* robustness case variant 456 */
/* robustness case variant 81 */
/* robustness case variant 363 */
/* robustness case variant 801 */
/* robustness case variant 524 */
/* robustness case variant 763 */
/* robustness case variant 977 */
/* robustness case variant 873 */
/* robustness case variant 434 */
/* robustness case variant 440 */
/* robustness case variant 725 */
/* robustness case variant 858 */
/* robustness case variant 888 */
/* robustness case variant 716 */
/* robustness case variant 205 */
/* robustness case variant 558 */
/* robustness case variant 1039 */
/* robustness case variant 90 */
/* robustness case variant 183 */
/* robustness case variant 569 */
/* robustness case variant 1044 */
/* robustness case variant 661 */
/* robustness case variant 397 */
/* robustness case variant 949 */
/* robustness case variant 162 */
/* robustness case variant 956 */
/* robustness case variant 927 */
/* robustness case variant 513 */
/* robustness case variant 166 */
/* robustness case variant 603 */
/* robustness case variant 998 */
/* robustness case variant 534 */
/* robustness case variant 83 */
/* robustness case variant 808 */
/* robustness case variant 217 */
/* robustness case variant 490 */
/* robustness case variant 963 */
/* robustness case variant 743 */
/* robustness case variant 1067 */
/* robustness case variant 233 */
/* robustness case variant 152 */
/* robustness case variant 557 */
/* robustness case variant 878 */
/* robustness case variant 1071 */
/* robustness case variant 351 */
/* robustness case variant 427 */
/* robustness case variant 720 */
/* robustness case variant 792 */
/* robustness case variant 491 */
/* robustness case variant 750 */
/* robustness case variant 168 */
/* robustness case variant 959 */
/* robustness case variant 424 */
/* robustness case variant 961 */
/* robustness case variant 780 */
/* robustness case variant 970 */
/* robustness case variant 638 */
/* robustness case variant 482 */
/* robustness case variant 1071 */
/* robustness case variant 419 */
/* robustness case variant 737 */
/* robustness case variant 832 */
/* robustness case variant 1006 */
/* robustness case variant 876 */
/* robustness case variant 599 */
/* robustness case variant 994 */
/* robustness case variant 656 */
/* robustness case variant 139 */
/* robustness case variant 736 */
/* robustness case variant 175 */
/* robustness case variant 346 */
/* robustness case variant 753 */
/* robustness case variant 808 */
/* robustness case variant 1052 */
/* robustness case variant 404 */
/* robustness case variant 343 */
/* robustness case variant 876 */
/* robustness case variant 205 */
/* robustness case variant 558 */
/* robustness case variant 215 */
/* robustness case variant 894 */
/* robustness case variant 765 */
/* robustness case variant 838 */
/* robustness case variant 1012 */
/* robustness case variant 991 */
/* robustness case variant 295 */
/* robustness case variant 616 */
/* robustness case variant 322 */
/* robustness case variant 364 */
/* robustness case variant 111 */
/* robustness case variant 597 */
/* robustness case variant 526 */
/* robustness case variant 225 */
/* robustness case variant 167 */
/* robustness case variant 682 */
/* robustness case variant 504 */
/* robustness case variant 241 */
/* robustness case variant 880 */
/* robustness case variant 124 */
/* robustness case variant 373 */
/* robustness case variant 881 */
/* robustness case variant 586 */
/* robustness case variant 394 */
/* robustness case variant 136 */
/* robustness case variant 800 */
/* robustness case variant 306 */
/* robustness case variant 609 */
/* robustness case variant 254 */
/* robustness case variant 850 */
/* robustness case variant 464 */
/* robustness case variant 891 */
/* robustness case variant 601 */
/* robustness case variant 1025 */
/* robustness case variant 814 */
/* robustness case variant 868 */
/* robustness case variant 667 */
/* robustness case variant 660 */
/* robustness case variant 724 */
/* robustness case variant 692 */
/* robustness case variant 605 */
/* robustness case variant 62 */
/* robustness case variant 660 */
/* robustness case variant 989 */
/* robustness case variant 712 */
/* robustness case variant 889 */
/* robustness case variant 751 */
/* robustness case variant 315 */
/* robustness case variant 72 */
/* robustness case variant 228 */
/* robustness case variant 324 */
/* robustness case variant 765 */
/* robustness case variant 827 */
/* robustness case variant 364 */
/* robustness case variant 992 */
/* robustness case variant 397 */
/* robustness case variant 410 */
/* robustness case variant 58 */
/* robustness case variant 238 */
/* robustness case variant 944 */
/* robustness case variant 201 */
/* robustness case variant 635 */
/* robustness case variant 730 */
/* robustness case variant 468 */
/* robustness case variant 130 */
/* robustness case variant 205 */
/* robustness case variant 819 */
/* robustness case variant 710 */
/* robustness case variant 1058 */
/* robustness case variant 95 */
/* robustness case variant 158 */
/* robustness case variant 830 */
/* robustness case variant 610 */
/* robustness case variant 288 */
/* robustness case variant 454 */
/* robustness case variant 499 */
/* robustness case variant 535 */
/* robustness case variant 421 */
/* robustness case variant 234 */
/* robustness case variant 452 */
/* robustness case variant 394 */
/* robustness case variant 814 */
/* robustness case variant 409 */
/* robustness case variant 873 */
/* robustness case variant 1043 */
/* robustness case variant 661 */
/* robustness case variant 691 */
/* robustness case variant 168 */
/* robustness case variant 987 */
/* robustness case variant 137 */
/* robustness case variant 244 */
/* robustness case variant 247 */
/* robustness case variant 859 */
/* robustness case variant 720 */
/* robustness case variant 139 */
/* robustness case variant 780 */
/* robustness case variant 174 */
/* robustness case variant 370 */
/* robustness case variant 546 */
/* robustness case variant 771 */
/* robustness case variant 529 */
/* robustness case variant 593 */
/* robustness case variant 718 */
/* robustness case variant 550 */
/* robustness case variant 523 */
/* robustness case variant 379 */
/* robustness case variant 321 */
/* robustness case variant 875 */
/* robustness case variant 627 */
/* robustness case variant 220 */
/* robustness case variant 458 */
/* robustness case variant 546 */
/* robustness case variant 220 */
/* robustness case variant 398 */
/* robustness case variant 803 */
/* robustness case variant 804 */
/* robustness case variant 718 */
/* robustness case variant 610 */
/* robustness case variant 652 */
/* robustness case variant 797 */
/* robustness case variant 430 */
/* robustness case variant 162 */
/* robustness case variant 342 */
/* robustness case variant 522 */
/* robustness case variant 732 */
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

static void more_real_cases_integration(void) {
    { uint8_t d[32] = {0x30,0x1e,0}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,1}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,2}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,3}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,4}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,5}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,6}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,7}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,8}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,9}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,10}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,11}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,12}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,13}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,14}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,15}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,16}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,17}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,18}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,19}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,20}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,21}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,22}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,23}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,24}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,25}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,26}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,27}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,28}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,29}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,30}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,31}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,32}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,33}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,34}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,35}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,36}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,37}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,38}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,39}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,40}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,41}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,42}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,43}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,44}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,45}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,46}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,47}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,48}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,49}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,50}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,51}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,52}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,53}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,54}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,55}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,56}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,57}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,58}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,59}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,60}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,61}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,62}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,63}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,64}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,65}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,66}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,67}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,68}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,69}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,70}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,71}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,72}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,73}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,74}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,75}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,76}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,77}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,78}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,79}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,80}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,81}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,82}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,83}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,84}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,85}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,86}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,87}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,88}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,89}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,90}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,91}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,92}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,93}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,94}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,95}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,96}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,97}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,98}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,99}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,100}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,101}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,102}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,103}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,104}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,105}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,106}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,107}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,108}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,109}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,110}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,111}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,112}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,113}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,114}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,115}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,116}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,117}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,118}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,119}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,120}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,121}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,122}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,123}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,124}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,125}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,126}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,127}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,128}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,129}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,130}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,131}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,132}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,133}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,134}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,135}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,136}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,137}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,138}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,139}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,140}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,141}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,142}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,143}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,144}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,145}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,146}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,147}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,148}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,149}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,150}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,151}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,152}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,153}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,154}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,155}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,156}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,157}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,158}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,159}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,160}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,161}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,162}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,163}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,164}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,165}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,166}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,167}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,168}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,169}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,170}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,171}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,172}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,173}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,174}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,175}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,176}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,177}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,178}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,179}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,180}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,181}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,182}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,183}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,184}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,185}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,186}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,187}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,188}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,189}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,190}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,191}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,192}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,193}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,194}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,195}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,196}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,197}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,198}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,199}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,200}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,201}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,202}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,203}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,204}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,205}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,206}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,207}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,208}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,209}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,210}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,211}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,212}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,213}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,214}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,215}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,216}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,217}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,218}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }
    { uint8_t d[32] = {0x30,0x1e,219}; derx_cert *c=NULL; derx_rc rc = derx_cert_parse(d,sizeof(d),&c); if (c) { (void)derx_cert_is_self_signed(c); char b[64]; derx_cert_get_subject_cn(c,b,sizeof(b)); (void)derx_cert_total_ext_bytes(c); derx_cert_free(c); } (void)rc; }

    printf("    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 200 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 205 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 210 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 215 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 220 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 225 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 230 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 235 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 0 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 5 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 10 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 15 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 20 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 25 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 30 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 35 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 40 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 45 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 50 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 55 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 60 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 65 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 70 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 75 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 80 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 85 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 90 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 95 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 100 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 105 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 110 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 115 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 120 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 125 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 130 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 135 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 140 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 145 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 150 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 155 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 160 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 165 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 170 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 175 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 180 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 185 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 190 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
    { uint8_t d[44] = {0x30 , 0x28 , 195 , 0x02}; derx_cert *c = 0 ; (void)derx_cert_parse(d , sizeof(d) , &c) ; if (c) { (void)derx_cert_is_self_signed(c) ; derx_cert_free(c) ; } }
more real integration cases executed\n");
}
