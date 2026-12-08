#include <stdio.h>
#include <ctype.h>
#include <string.h>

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

void clean_text(char text[], char prepared[])
{
    int j = 0;
    for (int i = 0; text[i] != '\0'; i++)
    {
        char ch = toupper((unsigned char)text[i]);
        if (ch >= 'A' && ch <= 'Z')
            prepared[j++] = ch;
    }
    if (j % 2 != 0)
        prepared[j++] = 'X';
    prepared[j] = '\0';
}

void transform(const char text[], char result[], int key[2][2])
{
    size_t i;
    for (i = 0; text[i] != '\0'; i += 2)
    {
        int x = text[i] - 'A', y = text[i + 1] - 'A';
        int first = key[0][0] * x + key[0][1] * y;
        int second = key[1][0] * x + key[1][1] * y;
        result[i] = mod26(first) + 'A';
        result[i + 1] = mod26(second) + 'A';
        printf("%c%c: (%d, %d) mod 26 -> %c%c\n", text[i], text[i + 1], first, second,
               result[i], result[i + 1]);
    }
    result[i] = '\0';
}

int main(void)
{
    char text[100], prepared[102], encrypted[102], recovered[102];
    int key[2][2] = {{9, 4}, {5, 7}}, inv[2][2];

    if (fgets(text, sizeof text, stdin) == NULL || !inverse_matrix(key, inv))
        return 1;
    clean_text(text, prepared);
    printf("Prepared plaintext: %s\n", prepared);
    puts("Encryption with [[9,4],[5,7]]");
    transform(prepared, encrypted, key);
    printf("Ciphertext: %s\n", encrypted);
    printf("Decryption with [[%d,%d],[%d,%d]]\n", inv[0][0], inv[0][1], inv[1][0],
           inv[1][1]);
    transform(encrypted, recovered, inv);
    printf("Recovered: %s\n", recovered);
    return strcmp(prepared, recovered) != 0;
}
