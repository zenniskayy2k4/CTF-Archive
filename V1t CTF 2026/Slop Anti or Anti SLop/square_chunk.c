#include <openssl/bn.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s n state steps\n", argv[0]);
        return 1;
    }

    BIGNUM *n = NULL, *s = NULL, *ms = BN_new();
    BN_CTX *ctx = BN_CTX_new();
    BN_MONT_CTX *mont = BN_MONT_CTX_new();

    BN_dec2bn(&n, argv[1]);
    BN_dec2bn(&s, argv[2]);
    long steps = atol(argv[3]);

    BN_MONT_CTX_set(mont, n, ctx);
    BN_to_montgomery(ms, s, mont, ctx);

    for (long i = 0; i < steps; i++) {
        BN_mod_mul_montgomery(ms, ms, ms, mont, ctx);
    }

    BN_from_montgomery(s, ms, mont, ctx);
    char *out = BN_bn2dec(s);
    puts(out);

    OPENSSL_free(out);
    BN_free(ms);
    BN_free(n);
    BN_free(s);
    BN_MONT_CTX_free(mont);
    BN_CTX_free(ctx);
    return 0;
}