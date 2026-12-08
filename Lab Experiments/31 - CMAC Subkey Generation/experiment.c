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

void double_block(const unsigned char input[], unsigned char output[], int length,
                  unsigned char reduction)
{
    int high_bit = input[0] >> 7;

    for (int i = 0; i < length - 1; i++)
        output[i] = (input[i] << 1) | (input[i + 1] >> 7);
    output[length - 1] = input[length - 1] << 1;
    if (high_bit)
        output[length - 1] ^= reduction;
}

int subkeys(const char name[], const EVP_CIPHER *cipher, const unsigned char key[],
            int block, unsigned char reduction)
{
    const unsigned char zero[16] = {0};
    unsigned char l[32], k1[16], k2[16];

    if (crypt(cipher, 1, key, NULL, zero, block, l, 0) != block)
        return 0;
    double_block(l, k1, block, reduction);
    double_block(k1, k2, block, reduction);
    printf("%s, reduction constant 0x%02X\n", name, (unsigned int)reduction);
    show_hex("L:  ", l, block);
    show_hex("K1: ", k1, block);
    show_hex("K2: ", k2, block);
    return 1;
}

int main(void)
{
    const unsigned char tdea_key[24] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                                        0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01,
                                        0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23};
    const unsigned char aes_key[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
                                       0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};

    if (!subkeys("64-bit 3DES", EVP_des_ede3_ecb(), tdea_key, 8, 0x1B) ||
        !subkeys("128-bit AES", EVP_aes_128_ecb(), aes_key, 16, 0x87))
        return 1;
    puts("The shift multiplies by x in GF(2^b).");
    puts("If the high bit was 1, XOR applies the polynomial reduction.");
    return 0;
}
