#include <stdio.h>
#include <ctype.h>

int gcd(int a, int b)
{
    while (b != 0)
    {
        int temp = b;
        b = a % b;
        a = temp;
    }
    return a;
}

int mod_inverse(int a)
{
    for (int i = 1; i < 26; i++)
    {
        if ((a * i) % 26 == 1)
            return i;
    }
    return -1;
}

void encrypt(char text[], char result[], int a, int b)
{
    int i;
    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = text[i];
        if (isupper((unsigned char)ch))
            result[i] = (a * (ch - 'A') + b) % 26 + 'A';
        else if (islower((unsigned char)ch))
            result[i] = (a * (ch - 'a') + b) % 26 + 'a';
        else
            result[i] = ch;
    }
    result[i] = '\0';
}

void decrypt(char text[], char result[], int a, int b)
{
    int i;
    int inv = mod_inverse(a);
    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = text[i];
        if (isupper((unsigned char)ch))
            result[i] = (inv * (ch - 'A' - b + 26)) % 26 + 'A';
        else if (islower((unsigned char)ch))
            result[i] = (inv * (ch - 'a' - b + 26)) % 26 + 'a';
        else
            result[i] = ch;
    }
    result[i] = '\0';
}

int main()
{
    char text[100], result[100];
    int a, b, choice;

    printf("Allowed a:");
    for (int i = 0; i < 26; i++)
        if (gcd(i, 26) == 1)
            printf(" %d", i);
    printf("\nDisallowed a:");
    for (int i = 0; i < 26; i++)
        if (gcd(i, 26) != 1)
            printf(" %d", i);
    printf("\nAllowed b: every residue from 0 to 25\n");
    printf("Collision for a=2, b=3: E(0)=%d, E(13)=%d\n", (2 * 0 + 3) % 26,
           (2 * 13 + 3) % 26);
    printf("1. Encryption\n2. Decryption\n");
    if (scanf("%d", &choice) != 1)
        return 0;
    if (scanf(" %99[^\n]", text) != 1)
        return 0;
    if (scanf("%d%d", &a, &b) != 2)
        return 0;

    if (a < 1 || a > 25 || b < 0 || b > 25 || gcd(a, 26) != 1)
    {
        printf("Invalid key");
        return 0;
    }

    if (choice == 1)
        encrypt(text, result, a, b);
    else if (choice == 2)
        decrypt(text, result, a, b);
    else
    {
        printf("Invalid choice");
        return 0;
    }

    printf("Original text: %s\n", text);
    printf("Result: %s\n", result);
    return 0;
}
