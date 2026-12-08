#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/dsa.h>
#include <openssl/rsa.h>
#include <openssl/err.h>

EVP_PKEY *make_dsa_key(void)
{
    EVP_PKEY *params = NULL, *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_DSA, NULL);

    if (ctx == NULL || EVP_PKEY_paramgen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_dsa_paramgen_bits(ctx, 2048) <= 0 ||
        EVP_PKEY_CTX_set_dsa_paramgen_q_bits(ctx, 256) <= 0 ||
        EVP_PKEY_paramgen(ctx, &params) <= 0)
        goto cleanup;

    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new(params, NULL);
    if (ctx != NULL && EVP_PKEY_keygen_init(ctx) > 0)
    {
        if (EVP_PKEY_keygen(ctx, &key) <= 0)
        {
            EVP_PKEY_free(key);
            key = NULL;
        }
    }

cleanup:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(params);
    return key;
}

int sign_and_verify(EVP_PKEY *key, int rsa, const unsigned char message[],
                    size_t length, unsigned char signature[], size_t *size)
{
    EVP_MD_CTX *sign = EVP_MD_CTX_new(), *verify = EVP_MD_CTX_new();
    EVP_PKEY_CTX *sign_key = NULL, *verify_key = NULL;
    int success =
        sign != NULL && verify != NULL &&
        EVP_DigestSignInit(sign, &sign_key, EVP_sha256(), NULL, key) == 1 &&
        (!rsa || EVP_PKEY_CTX_set_rsa_padding(sign_key, RSA_PKCS1_PADDING) > 0) &&
        EVP_DigestSign(sign, signature, size, message, length) == 1 &&
        EVP_DigestVerifyInit(verify, &verify_key, EVP_sha256(), NULL, key) == 1 &&
        (!rsa || EVP_PKEY_CTX_set_rsa_padding(verify_key, RSA_PKCS1_PADDING) > 0) &&
        EVP_DigestVerify(verify, signature, *size, message, length) == 1;

    EVP_MD_CTX_free(sign);
    EVP_MD_CTX_free(verify);
    return success;
}

int compare(EVP_PKEY *key, int rsa)
{
    const unsigned char message[] = "CNS Lab signatures";
    unsigned char first[512], second[512];
    size_t first_size = sizeof first, second_size = sizeof second;

    if (key == NULL ||
        !sign_and_verify(key, rsa, message, sizeof message - 1, first, &first_size) ||
        !sign_and_verify(key, rsa, message, sizeof message - 1, second, &second_size))
        return 0;

    int equal = first_size == second_size && memcmp(first, second, first_size) == 0;
    printf("%s: both signatures verified; signatures %s.\n",
           rsa ? "RSA-PKCS#1 v1.5" : "Randomized DSA", equal ? "are equal" : "differ");
    return 1;
}

int main(void)
{
    EVP_PKEY *rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    EVP_PKEY *dsa = make_dsa_key();
    int success = compare(rsa, 1) && compare(dsa, 0);

    if (!success)
        ERR_print_errors_fp(stderr);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(dsa);
    return !success;
}
