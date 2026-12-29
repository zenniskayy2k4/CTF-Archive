
#define _GNU_SOURCE
#include <time.h>
time_t time(time_t *t) {
    if (t) *t = 1000000000UL;
    return 1000000000UL;
}
