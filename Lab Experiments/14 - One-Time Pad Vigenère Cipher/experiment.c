#include <stdio.h>

void encrypt(char text[], char result[], int key[])
{
    int i;
    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = text[i];
        result[i] = (ch - 'a' + key[i]) % 26 + 'a';
    }
    result[i] = '\0';
}

void find_key(char cipher[], char target[], int new_key[])
{
    for (int i = 0; cipher[i] != '\0'; i++)
    {
        int c = cipher[i] - 'a';
        int p = target[i] - 'a';
        new_key[i] = (c - p + 26) % 26;
    }
}

void decrypt(char text[], char result[], int key[])
{
    int i;
    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = text[i];
        result[i] = (ch - 'a' - key[i] + 26) % 26 + 'a';
    }
    result[i] = '\0';
}

int main()
{
    char text[] = "sendmoremoney";
    char target[] = "cashnotneeded";
    char result[100], decrypted[100];

    int key[] = {9, 0, 1, 7, 23, 15, 21, 14, 11, 11, 2, 8, 9};
    int new_key[13];

    encrypt(text, result, key);
    printf("Plaintext: %s\n", text);
    printf("Ciphertext: %s\n", result);

    find_key(result, target, new_key);
    printf("Target plaintext: %s\n", target);
    printf("New key: ");

    for (int i = 0; i < 13; i++)
        printf("%s%d", i == 0 ? "" : " ", new_key[i]);

    decrypt(result, decrypted, new_key);
    printf("\nDecrypted text: %s\n", decrypted);
    return 0;
}
