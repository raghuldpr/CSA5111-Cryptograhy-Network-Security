#include <stdio.h>
#include <ctype.h>
#include <string.h>

void encrypt(char text[], char result[], char key[])
{
    int i;
    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = text[i];
        if (isupper((unsigned char)ch))
            result[i] = key[ch - 'A'];
        else if (islower((unsigned char)ch))
            result[i] = tolower(key[ch - 'a']);
        else
            result[i] = ch;
    }
    result[i] = '\0';
}

void decrypt(char text[], char result[], char key[])
{
    int i;
    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = text[i];
        result[i] = ch;
        if (isalpha((unsigned char)ch))
        {
            char upper = toupper((unsigned char)ch);
            for (int j = 0; j < 26; j++)
            {
                if (key[j] == upper)
                {
                    if (isupper((unsigned char)ch))
                        result[i] = j + 'A';
                    else
                        result[i] = j + 'a';
                    break;
                }
            }
        }
    }
    result[i] = '\0';
}

int main()
{
    char text[100], result[100];
    char key[27];
    int used[26] = {0};
    int choice;
    printf("1. Encryption\n2. Decryption\n");
    if (scanf("%d", &choice) != 1)
        return 0;
    if (scanf("%26s", key) != 1 || strlen(key) != 26)
        return 1;
    for (int i = 0; i < 26; i++)
    {
        int letter = toupper((unsigned char)key[i]);
        if (letter < 'A' || letter > 'Z' || used[letter - 'A'])
        {
            puts("Invalid substitution alphabet");
            return 1;
        }
        used[letter - 'A'] = 1;
        key[i] = letter;
    }
    if (scanf(" %99[^\n]", text) != 1)
        return 0;
    if (choice == 1)
        encrypt(text, result, key);
    else if (choice == 2)
        decrypt(text, result, key);
    else
    {
        printf("Invalid choice");
        return 0;
    }
    printf("Original text: %s\n", text);
    printf("Result: %s\n", result);
    return 0;
}
