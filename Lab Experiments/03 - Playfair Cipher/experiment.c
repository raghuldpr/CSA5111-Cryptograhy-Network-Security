#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <stdlib.h>

char matrix[5][5];

void generate_matrix(char keyword[])
{
    int used[26] = {0};
    int index = 0;
    used['J' - 'A'] = 1;

    for (int i = 0; keyword[i] != '\0'; i++)
    {
        char ch = toupper((unsigned char)keyword[i]);
        if (ch == 'J')
            ch = 'I';

        if (ch >= 'A' && ch <= 'Z')
        {
            if (used[ch - 'A'] == 0)
            {
                matrix[index / 5][index % 5] = ch;
                index++;
                used[ch - 'A'] = 1;
            }
        }
    }

    for (int i = 0; i < 26; i++)
    {
        if (used[i] == 0)
        {
            matrix[index / 5][index % 5] = i + 'A';
            index++;
        }
    }
}

void print_matrix()
{
    printf("Playfair Matrix:\n");
    for (int i = 0; i < 5; i++)
    {
        for (int j = 0; j < 5; j++)
            printf("%s%c", j == 0 ? "" : " ", matrix[i][j]);
        printf("\n");
    }
}

void clean_text(char text[], char clean[])
{
    int index = 0;
    for (int i = 0; text[i] != '\0'; i++)
    {
        char ch = toupper((unsigned char)text[i]);
        if (ch == 'J')
            ch = 'I';
        if (ch >= 'A' && ch <= 'Z')
            clean[index++] = ch;
    }
    clean[index] = '\0';
}

void prepare_text(char text[], char prepared[])
{
    char clean[100];
    int index = 0;
    clean_text(text, clean);

    for (int i = 0; clean[i] != '\0'; i++)
    {
        prepared[index++] = clean[i];

        char filler = 'X';
        if (clean[i] == 'X')
            filler = 'Z';

        if (clean[i + 1] == '\0')
            prepared[index++] = filler;
        else if (clean[i] == clean[i + 1])
            prepared[index++] = filler;
        else
        {
            prepared[index++] = clean[i + 1];
            i++;
        }
    }
    prepared[index] = '\0';
}

void find_position(char ch, int *row, int *col)
{
    for (int i = 0; i < 5; i++)
    {
        for (int j = 0; j < 5; j++)
        {
            if (matrix[i][j] == ch)
            {
                *row = i;
                *col = j;
                return;
            }
        }
    }
    /* The prepared alphabet must match the 25 letters in the square. */
    abort();
}

void encrypt(char text[], char result[])
{
    int i;
    int r1, c1, r2, c2;
    for (i = 0; text[i] != '\0'; i += 2)
    {
        find_position(text[i], &r1, &c1);
        find_position(text[i + 1], &r2, &c2);

        if (r1 == r2)
        {
            result[i] = matrix[r1][(c1 + 1) % 5];
            result[i + 1] = matrix[r2][(c2 + 1) % 5];
        }
        else if (c1 == c2)
        {
            result[i] = matrix[(r1 + 1) % 5][c1];
            result[i + 1] = matrix[(r2 + 1) % 5][c2];
        }
        else
        {
            result[i] = matrix[r1][c2];
            result[i + 1] = matrix[r2][c1];
        }
    }
    result[i] = '\0';
}

void decrypt(char text[], char result[])
{
    int i;
    int r1, c1, r2, c2;
    for (i = 0; text[i] != '\0'; i += 2)
    {
        find_position(text[i], &r1, &c1);
        find_position(text[i + 1], &r2, &c2);

        if (r1 == r2)
        {
            result[i] = matrix[r1][(c1 + 4) % 5];
            result[i + 1] = matrix[r2][(c2 + 4) % 5];
        }
        else if (c1 == c2)
        {
            result[i] = matrix[(r1 + 4) % 5][c1];
            result[i + 1] = matrix[(r2 + 4) % 5][c2];
        }
        else
        {
            result[i] = matrix[r1][c2];
            result[i + 1] = matrix[r2][c1];
        }
    }
    result[i] = '\0';
}

int main()
{
    char keyword[100], text[100];
    char prepared[200], result[200];
    int choice;

    printf("1. Encryption\n2. Decryption\n");

    if (scanf("%d", &choice) != 1)
        return 0;
    if (scanf("%99s", keyword) != 1)
        return 0;
    if (scanf(" %99[^\n]", text) != 1)
        return 0;

    generate_matrix(keyword);
    print_matrix();

    if (choice == 1)
    {
        prepare_text(text, prepared);
        printf("Prepared text: %s\n", prepared);
        encrypt(prepared, result);
    }
    else if (choice == 2)
    {
        clean_text(text, prepared);
        if (strlen(prepared) % 2 != 0)
        {
            printf("Invalid ciphertext");
            return 0;
        }
        decrypt(prepared, result);
    }
    else
    {
        printf("Invalid choice");
        return 0;
    }

    printf("Original text: %s\n", text);
    printf("Result: %s\n", result);
    return 0;
}
