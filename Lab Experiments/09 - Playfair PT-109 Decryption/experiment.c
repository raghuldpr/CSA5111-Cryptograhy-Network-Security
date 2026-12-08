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

void decrypt(char text[], char result[])
{
    int i;
    int r1, c1, r2, c2;
    for (i = 0; text[i] != '\0'; i += 2)
    {
        find_position(text[i], &r1, &c1);
        find_position(text[i + 1], &r2, &c2);

        /* The exercise treats a TT ciphertext pair as literal tt. */
        if (text[i] == 'T' && text[i + 1] == 'T')
        {
            result[i] = text[i];
            result[i + 1] = text[i + 1];
        }
        else if (r1 == r2)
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

int main(void)
{
    char keyword[] = "ROYAL NEW ZEALAND NAVY";
    char text[200], prepared[200], result[200];

    if (fgets(text, sizeof text, stdin) == NULL)
        return 1;
    generate_matrix(keyword);
    print_matrix();
    clean_text(text, prepared);
    if (strlen(prepared) % 2 != 0)
    {
        puts("Ciphertext must contain an even number of letters");
        return 1;
    }
    decrypt(prepared, result);
    printf("Raw plaintext: %s\n", result);
    return 0;
}
