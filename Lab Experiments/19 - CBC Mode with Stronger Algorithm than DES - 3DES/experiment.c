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

int demonstrate(const char name[], const EVP_CIPHER *mode, const unsigned char key[])
{
    const unsigned char plain[] = "HELLO CBC MODE";
    unsigned char iv[16] = {0}, cipher[64], recovered[64];
    int length = sizeof plain - 1;
    int written = crypt(mode, 1, key, iv, plain, length, cipher, 1);
    if (written < 0)
        return 0;

    printf("%s\n", name);
    show_hex("Ciphertext: ", cipher, written);
    int size = crypt(mode, 0, key, iv, cipher, written, recovered, 1);
    if (size != length || memcmp(plain, recovered, length) != 0)
        return 0;
    printf("Recovered: %.*s\n", size, recovered);
    return 1;
}

int main(void)
{
    const unsigned char aes_key[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
                                       0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
    const unsigned char tdea_key[24] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                                        0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01,
                                        0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23};

    if (!demonstrate("AES-128-CBC", EVP_aes_128_cbc(), aes_key) ||
        !demonstrate("Three-key 3DES-CBC", EVP_des_ede3_cbc(), tdea_key))
        return 1;

    puts("Security choice: AES. DES and 3DES are legacy.");
    puts("Performance choice: AES on systems with AES acceleration.");
    puts("One DES pass costs less than the three passes of 3DES.");
    return 0;
}
