#include "utils.hpp"
#include <cstring>

int add(int a, int b) {
    return a + b;
}

void insecure_copy(char *dest, const char *src) {
    strcpy(dest, src);  // potential buffer overflow
}
