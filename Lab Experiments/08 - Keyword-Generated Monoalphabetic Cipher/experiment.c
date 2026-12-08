#include <stdio.h>
#include <ctype.h>

void generate_key(char keyword[], char key[])
{
    int used[26] = {0};
    int index = 0;
    for (int i = 0; keyword[i] != '\0'; i++)
    {
        char ch = toupper((unsigned char)keyword[i]);
        if (ch >= 'A' && ch <= 'Z')
        {
            if (used[ch - 'A'] == 0)
            {
                key[index] = ch;
                index++;
                used[ch - 'A'] = 1;
            }
        }
    }

    for (int i = 0; i < 26; i++)
    {
        if (used[i] == 0)
        {
            key[index] = i + 'A';
            index++;
        }
    }
    key[index] = '\0';
}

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
    char keyword[100], key[27];
    int choice;
    printf("1. Encryption\n2. Decryption\n");
    if (scanf("%d", &choice) != 1)
        return 0;
    printf("Enter keyword: ");
    if (scanf("%99s", keyword) != 1)
        return 0;
    generate_key(keyword, key);
    printf("Generated key: %s\n", key);
    printf("Enter text: ");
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
