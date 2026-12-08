#include <stdio.h>
#include <ctype.h>
#include <string.h>

struct Frequency
{
    char letter;
    int count;
};

struct Candidate
{
    char text[100];
    int score;
};

void count_frequency(char text[], struct Frequency f[])
{
    for (int i = 0; i < 26; i++)
    {
        f[i].letter = i + 'A';
        f[i].count = 0;
    }
    for (int i = 0; text[i] != '\0'; i++)
    {
        char ch = toupper((unsigned char)text[i]);
        if (ch >= 'A' && ch <= 'Z')
            f[ch - 'A'].count++;
    }
}

void sort_frequency(struct Frequency f[])
{
    for (int i = 0; i < 25; i++)
    {
        int max = i;
        for (int j = i + 1; j < 26; j++)
        {
            if (f[j].count > f[max].count)
                max = j;
        }
        struct Frequency temp = f[i];
        f[i] = f[max];
        f[max] = temp;
    }
}

void generate_mapping(struct Frequency f[], char mapping[])
{
    char english[] = "ETAOINSHRDLCUMWFGYPBVKJXQZ";
    for (int i = 0; i < 26; i++)
        mapping[f[i].letter - 'A'] = english[i];
    mapping[26] = '\0';
}

void decrypt(char text[], char result[], char mapping[])
{
    int i;
    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = toupper((unsigned char)text[i]);
        if (ch >= 'A' && ch <= 'Z')
            result[i] = mapping[ch - 'A'];
        else
            result[i] = text[i];
    }
    result[i] = '\0';
}

int calculate_score(char text[])
{
    int score = 0;
    char patterns[][4] = {"THE", "AND", "ING", "ION", "ENT",
                          "TH",  "HE",  "IN",  "ER",  "AN"};
    for (int i = 0; i < 10; i++)
    {
        char *p = text;
        while ((p = strstr(p, patterns[i])) != NULL)
        {
            score += strlen(patterns[i]);
            p++;
        }
    }
    return score;
}

void sort_candidates(struct Candidate c[], int count)
{
    for (int i = 0; i < count - 1; i++)
    {
        int max = i;
        for (int j = i + 1; j < count; j++)
        {
            if (c[j].score > c[max].score)
                max = j;
        }
        struct Candidate temp = c[i];
        c[i] = c[max];
        c[max] = temp;
    }
}

void frequency_attack(char text[], int n)
{
    struct Frequency f[26];
    struct Candidate c[326];
    char mapping[27], temp_mapping[27];
    int count = 0;

    count_frequency(text, f);
    sort_frequency(f);
    generate_mapping(f, mapping);

    decrypt(text, c[count].text, mapping);
    c[count].score = calculate_score(c[count].text);
    count++;

    for (int i = 0; i < 25; i++)
    {
        for (int j = i + 1; j < 26; j++)
        {
            if (f[i].count == 0 || f[j].count == 0)
                continue;
            strcpy(temp_mapping, mapping);
            int x = f[i].letter - 'A';
            int y = f[j].letter - 'A';
            char temp = temp_mapping[x];
            temp_mapping[x] = temp_mapping[y];
            temp_mapping[y] = temp;
            decrypt(text, c[count].text, temp_mapping);
            c[count].score = calculate_score(c[count].text);
            count++;
        }
    }
    sort_candidates(c, count);
    if (n > count)
        n = count;
    for (int i = 0; i < n; i++)
    {
        printf("\nRank: %d\n", i + 1);
        printf("Text: %s\n", c[i].text);
        printf("Score: %d\n", c[i].score);
    }
}

int main()
{
    char text[100];
    int n;
    printf("Enter ciphertext: ");
    if (scanf(" %99[^\n]", text) != 1)
        return 0;
    printf("Number of possible plaintexts: ");
    if (scanf("%d", &n) != 1 || n < 1)
        return 0;
    frequency_attack(text, n);
    return 0;
}
