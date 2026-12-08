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

void show_changed(const char label[], const unsigned char a[], const unsigned char b[])
{
    printf("%s", label);
    for (int i = 0; i < 3; i++)
    {
        int bits = 0;
        for (int j = 0; j < 16; j++)
        {
            unsigned int diff = a[16 * i + j] ^ b[16 * i + j];
            while (diff != 0)
            {
                bits += diff & 1;
                diff >>= 1;
            }
        }
        printf(" %d", bits);
    }
    putchar('\n');
}

int demonstrate(const char name[], const EVP_CIPHER *mode)
{
    const unsigned char plain[48] = "Block number oneBlock number twoBlock number 003";
    const unsigned char key[16] = {0}, iv[16] = {0};
    unsigned char altered[48], cipher[64], changed_cipher[64], decoded[64];

    if (crypt(mode, 1, key, iv, plain, 48, cipher, 0) != 48)
        return 0;

    memcpy(changed_cipher, cipher, 48);
    changed_cipher[0] ^= 1;
    if (crypt(mode, 0, key, iv, changed_cipher, 48, decoded, 0) != 48)
        return 0;
    puts(name);
    show_changed("Flip a ciphertext bit in C1; changed bits in P1/P2/P3:", plain,
                 decoded);

    memcpy(altered, plain, 48);
    altered[0] ^= 1;
    if (crypt(mode, 1, key, iv, altered, 48, changed_cipher, 0) != 48 ||
        crypt(mode, 0, key, iv, changed_cipher, 48, decoded, 0) != 48)
        return 0;
    show_changed("Flip a source bit in P1; changed bits in C1/C2/C3:", cipher,
                 changed_cipher);
    show_changed("After decryption; changed bits in P1/P2/P3:", plain, decoded);
    return memcmp(altered, decoded, 48) == 0;
}

int main(void)
{
    return !(demonstrate("AES-ECB", EVP_aes_128_ecb()) &&
             demonstrate("AES-CBC", EVP_aes_128_cbc()));
}
