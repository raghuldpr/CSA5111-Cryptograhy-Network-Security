#include <stdio.h>

int mod26(int n)
{
    return (n % 26 + 26) % 26;
}

int mod_inverse(int n)
{
    for (int i = 1; i < 26; i++)
    {
        if (mod26(n * i) == 1)
            return i;
    }
    return -1;
}

int inverse_matrix(int key[2][2], int inv[2][2])
{
    int a = key[0][0];
    int b = key[0][1];
    int c = key[1][0];
    int d = key[1][1];

    int det = mod26(a * d - b * c);
    int det_inv = mod_inverse(det);

    if (det_inv == -1)
        return 0;

    inv[0][0] = mod26(det_inv * d);
    inv[0][1] = mod26(det_inv * (-b));
    inv[1][0] = mod26(det_inv * (-c));
    inv[1][1] = mod26(det_inv * a);
    return 1;
}

void find_key(int C[2][2], int inv[2][2], int key[2][2])
{
    for (int i = 0; i < 2; i++)
    {
        for (int j = 0; j < 2; j++)
        {
            key[i][j] = mod26(C[i][0] * inv[0][j] + C[i][1] * inv[1][j]);
        }
    }
}

void show_key(const char label[], int key[2][2])
{
    printf("%s: [[%d,%d],[%d,%d]]\n", label, key[0][0], key[0][1], key[1][0],
           key[1][1]);
}

int main(void)
{
    int plain[2][2] = {{7, 11}, {4, 15}}; /* HE and LP as columns */
    int cipher[2][2] = {{1, 3}, {11, 4}}; /* BL and DE as columns */
    int inverse[2][2], recovered[2][2];
    int chosen[2][2] = {{1, 0}, {0, 1}}; /* BA and AB as columns */
    int answers[2][2];

    if (!inverse_matrix(plain, inverse))
        return 1;
    find_key(cipher, inverse, recovered);
    puts("Known pairs: HE -> BL, LP -> DE");
    show_key("Recovered as C * P^-1 modulo 26", recovered);

    /* Simulate the original encryptor for the two chosen blocks. */
    find_key(chosen, recovered, answers);
    printf("Chosen pairs: BA -> %c%c, AB -> %c%c\n", answers[0][0] + 'A',
           answers[1][0] + 'A', answers[0][1] + 'A', answers[1][1] + 'A');
    show_key("Chosen ciphertext columns give the key directly", answers);
    return 0;
}
