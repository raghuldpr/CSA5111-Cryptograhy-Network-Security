#include <stdio.h>
#include <string.h>

void count_frequency(char text[])
{
    int freq[256] = {0};
    for (int i = 0; text[i] != '\0'; i++)
        freq[(unsigned char)text[i]]++;

    printf("Symbol frequencies:\n");
    for (int i = 0; i < 256; i++)
    {
        if (freq[i] > 0)
            printf("%c : %d\n", i, freq[i]);
    }
}

void decrypt(char text[], char result[])
{
    char symbols[] = "52-+8134609*=.();?@:";
    char plain[] = "ABCDEFGHILMNOPRSTUVY";
    int i;
    for (i = 0; text[i] != '\0'; i++)
    {
        result[i] = text[i];
        for (int j = 0; symbols[j] != '\0'; j++)
        {
            if (text[i] == symbols[j])
            {
                result[i] = plain[j];
                break;
            }
        }
    }
    result[i] = '\0';
}

void normalize(char text[], char normalized[])
{
    const char *symbols[] = {"‡", "†", "¶", "—"};
    const char ascii[] = "=+@-";
    int length = 0;

    for (size_t i = 0; text[i] != '\0';)
    {
        int found = 0;
        for (int j = 0; j < 4; j++)
        {
            size_t width = strlen(symbols[j]);
            if (strncmp(text + i, symbols[j], width) == 0)
            {
                normalized[length++] = ascii[j];
                i += width;
                found = 1;
                break;
            }
        }
        if (!found)
        {
            if (text[i] != ' ' && text[i] != '\n' && text[i] != '\r')
                normalized[length++] = text[i];
            i++;
        }
    }
    normalized[length] = '\0';
}

int count_pattern(const char *text, const char *pattern)
{
    int count = 0;
    while ((text = strstr(text, pattern)) != NULL)
    {
        count++;
        text++;
    }
    return count;
}

int main(void)
{
    char text[1000], normalized[1000], result[1000];

    if (fgets(text, sizeof text, stdin) == NULL)
        return 1;
    normalize(text, normalized);
    count_frequency(normalized);
    printf("Recurring pairs 48 and ;4: %d and %d\n", count_pattern(normalized, "48"),
           count_pattern(normalized, ";4"));
    printf("Candidate for THE (;48): %d occurrences\n",
           count_pattern(normalized, ";48"));
    puts("Working deductions: 8 -> E, ; -> T, 4 -> H");
    decrypt(normalized, result);
    printf("Plaintext: %s\n", result);
    return 0;
}
