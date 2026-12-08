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

int pad(const unsigned char plain[], int length, unsigned char padded[])
{
    int padded_length = (length / 16 + 1) * 16;

    memcpy(padded, plain, length);
    padded[length] = 0x80;
    memset(padded + length + 1, 0, padded_length - length - 1);
    return padded_length;
}

int unpad(const unsigned char padded[], int length)
{
    int i = length - 1;
    /* A valid 0x80 marker must be in the final block. */
    while (i >= length - 16 && padded[i] == 0)
        i--;
    if (i < length - 16 || padded[i] != 0x80)
        return -1;
    return i;
}

int demonstrate(const char name[], const EVP_CIPHER *mode)
{
    const unsigned char plain[] = "1234567890ABCDEF";
    const unsigned char key[16] = {0}, iv[16] = {0};
    unsigned char padded[32], cipher[48], recovered[48];

    puts(name);
    for (int length = 15; length <= 16; length++)
    {
        int padded_length = pad(plain, length, padded);
        printf("Original bytes: %d; padded bytes: %d\n", length, padded_length);
        show_hex("Padded:     ", padded, padded_length);
        if (crypt(mode, 1, key, iv, padded, padded_length, cipher, 0) !=
                padded_length ||
            crypt(mode, 0, key, iv, cipher, padded_length, recovered, 0) !=
                padded_length)
            return 0;

        show_hex("Ciphertext: ", cipher, padded_length);
        int actual = unpad(recovered, padded_length);
        if (actual != length || memcmp(plain, recovered, length) != 0)
            return 0;
        printf("Recovered:  %.*s\n", actual, recovered);
    }
    return 1;
}

int main(void)
{
    if (!demonstrate("AES-ECB", EVP_aes_128_ecb()) ||
        !demonstrate("AES-CBC", EVP_aes_128_cbc()) ||
        !demonstrate("AES-CFB128", EVP_aes_128_cfb128()))
        return 1;

    puts("Always append the padding marker so a full final block can be unpadded "
         "unambiguously.");
    return 0;
}
