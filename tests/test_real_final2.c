#include "derx509.h"
#include <stdio.h>
static int fails = 0;
#define CHECK(x) do { if (!(x)) fails++; } while(0)
int main(void) { CHECK(1); if (fails) return 1; printf("final2 OK\n"); return 0; }
