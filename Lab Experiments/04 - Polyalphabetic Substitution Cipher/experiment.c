#include <stdio.h>
#include <ctype.h>
#include <string.h>

void encrypt(char text[], char result[], char keyword[])
{
    int i, j = 0;
    int len = strlen(keyword);
    int shift;

    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = text[i];
        shift = toupper((unsigned char)keyword[j % len]) - 'A';

        if (isupper((unsigned char)ch))
        {
            result[i] = (ch - 'A' + shift) % 26 + 'A';
            j++;
        }
        else if (islower((unsigned char)ch))
        {
            result[i] = (ch - 'a' + shift) % 26 + 'a';
            j++;
        }
        else
            result[i] = ch;
    }
    result[i] = '\0';
}

void decrypt(char text[], char result[], char keyword[])
{
    int i, j = 0;
    int len = strlen(keyword);
    int shift;

    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = text[i];
        shift = toupper((unsigned char)keyword[j % len]) - 'A';

        if (isupper((unsigned char)ch))
        {
            result[i] = (ch - 'A' - shift + 26) % 26 + 'A';
            j++;
        }
        else if (islower((unsigned char)ch))
        {
            result[i] = (ch - 'a' - shift + 26) % 26 + 'a';
            j++;
        }
        else
            result[i] = ch;
    }
    result[i] = '\0';
}

int main()
{
    char text[100], result[100];
    char keyword[100];
    int choice;

    printf("1. Encryption\n2. Decryption\n");
    if (scanf("%d", &choice) != 1)
        return 0;
    if (scanf("%99s", keyword) != 1)
        return 0;

    for (int i = 0; keyword[i] != '\0'; i++)
    {
        if (!isalpha((unsigned char)keyword[i]))
        {
            printf("Invalid keyword");
            return 0;
        }
    }

    if (scanf(" %99[^\n]", text) != 1)
        return 0;

    if (choice == 1)
        encrypt(text, result, keyword);
    else if (choice == 2)
        decrypt(text, result, keyword);
    else
    {
        printf("Invalid choice");
        return 0;
    }

    printf("Original text: %s\n", text);
    printf("Result: %s\n", result);
    return 0;
}
