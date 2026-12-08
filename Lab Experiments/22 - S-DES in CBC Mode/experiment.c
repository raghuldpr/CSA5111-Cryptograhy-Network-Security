#include <stdio.h>

int P10[] = {3, 5, 2, 7, 4, 10, 1, 9, 8, 6};
int P8[] = {6, 3, 7, 4, 8, 5, 10, 9};
int IP[] = {2, 6, 3, 1, 4, 8, 5, 7};
int FP[] = {4, 1, 3, 5, 7, 2, 8, 6};
int EP[] = {4, 1, 2, 3, 2, 3, 4, 1};
int P4[] = {2, 4, 3, 1};

int S0[4][4] = {{1, 0, 3, 2}, {3, 2, 1, 0}, {0, 2, 1, 3}, {3, 1, 3, 2}};
int S1[4][4] = {{0, 1, 2, 3}, {2, 0, 1, 3}, {3, 0, 1, 0}, {2, 1, 0, 3}};

int permute(int x, int t[], int n, int bits)
{
    int r = 0;
    for (int i = 0; i < n; i++)
        r = (r << 1) | ((x >> (bits - t[i])) & 1);
    return r;
}

int rotate(int x, int n)
{
    return ((x << n) | (x >> (5 - n))) & 31;
}

void keygen(int key, int *k1, int *k2)
{
    int x = permute(key, P10, 10, 10);
    int L = x >> 5, R = x & 31;
    L = rotate(L, 1);
    R = rotate(R, 1);
    *k1 = permute((L << 5) | R, P8, 8, 10);
    L = rotate(L, 2);
    R = rotate(R, 2);
    *k2 = permute((L << 5) | R, P8, 8, 10);
}

int sbox(int x, int s[4][4])
{
    int row = ((x & 8) >> 2) | (x & 1);
    int col = (x >> 1) & 3;
    return s[row][col];
}

int fk(int x, int k)
{
    int L = x >> 4, R = x & 15;
    int y = permute(R, EP, 8, 4) ^ k;
    int z = (sbox(y >> 4, S0) << 2) | sbox(y & 15, S1);
    return ((L ^ permute(z, P4, 4, 4)) << 4) | R;
}

int SDES(int x, int k1, int k2)
{
    x = permute(x, IP, 8, 8);
    x = fk(x, k1);
    x = ((x & 15) << 4) | (x >> 4);
    x = fk(x, k2);
    return permute(x, FP, 8, 8);
}

void encrypt_cbc(int p[], int c[], int n, int iv, int k1, int k2)
{
    int prev = iv;
    for (int i = 0; i < n; i++)
    {
        c[i] = SDES(p[i] ^ prev, k1, k2);
        prev = c[i];
    }
}

void decrypt_cbc(int c[], int p[], int n, int iv, int k1, int k2)
{
    int prev = iv;
    for (int i = 0; i < n; i++)
    {
        p[i] = SDES(c[i], k2, k1) ^ prev;
        prev = c[i];
    }
}

void show(char name[], int a[], int n)
{
    printf("%s", name);
    for (int i = 0; i < n; i++)
        printf("%s%02X", i == 0 ? "" : " ", (unsigned int)a[i]);
    printf("\n");
}

int main()
{
    int p[] = {0x01, 0x23}, c[2], r[2];
    int iv = 0xAA, k1, k2;
    keygen(0x1FD, &k1, &k2);
    encrypt_cbc(p, c, 2, iv, k1, k2);
    decrypt_cbc(c, r, 2, iv, k1, k2);
    show("Plaintext : ", p, 2);
    show("Ciphertext: ", c, 2);
    show("Recovered : ", r, 2);
    return 0;
}
