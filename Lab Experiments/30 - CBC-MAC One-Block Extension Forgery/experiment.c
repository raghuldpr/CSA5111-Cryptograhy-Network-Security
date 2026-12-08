#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>

/* The caller reserves an extra block for EVP's output buffer. */
int crypt(const EVP_CIPHER *cipher, int encrypt, const unsigned char key[],
          const unsigned char iv[], const unsigned char input[], int length,
          unsigned char output[], int use_pkcs7)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int first = 0, last = 0, result = -1;

    if (ctx != NULL && EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, encrypt) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, use_pkcs7) == 1 &&
        EVP_CipherUpdate(ctx, output, &first, input, length) == 1 &&
        EVP_CipherFinal_ex(ctx, output + first, &last) == 1)
        result = first + last;
    else
        ERR_print_errors_fp(stderr);
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

void show_hex(const char label[], const unsigned char data[], int length)
{
    printf("%s", label);
    for (int i = 0; i < length; i++)
        printf("%02X", (unsigned int)data[i]);
    putchar('\n');
}

int main(void)
{
    const unsigned char key[16] = {0};
    const unsigned char iv[16] = {0};
    const unsigned char message[16] = "CNS Lab CBC-MAC!";
    unsigned char original[32], extended[32], chained[48];

    if (crypt(EVP_aes_128_cbc(), 1, key, iv, message, 16, original, 0) != 16)
        return 1;

    memcpy(extended, message, 16);
    for (int i = 0; i < 16; i++)
        extended[16 + i] = message[i] ^ original[i];

    if (crypt(EVP_aes_128_cbc(), 1, key, iv, extended, 32, chained, 0) != 32)
        return 1;

    show_hex("One-block CBC-MAC: ", original, 16);
    show_hex("Two-block CBC-MAC: ", chained + 16, 16);
    int equal = memcmp(original, chained + 16, 16) == 0;
    printf("Tags equal: %s\n", equal ? "yes" : "no");
    return !equal;
}
