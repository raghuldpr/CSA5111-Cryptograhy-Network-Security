#include <stdio.h>
#include <ctype.h>
#include <string.h>

struct Candidate
{
    int key;
    char text[100];
    int score;
};

void decrypt(char text[], char result[], int k)
{
    int i;
    for (i = 0; text[i] != '\0'; i++)
    {
        char ch = text[i];
        if (isupper((unsigned char)ch))
            result[i] = (ch - 'A' - k + 26) % 26 + 'A';
        else if (islower((unsigned char)ch))
            result[i] = (ch - 'a' - k + 26) % 26 + 'a';
        else
            result[i] = ch;
    }
    result[i] = '\0';
}

int calculate_score(char text[])
{
    const char *patterns[] = {"THE", "AND", "ING", "ION", "TH", "HE", "IN", "ER", "AN"};
    char upper[100];
    int score = 0;

    size_t length = strlen(text);
    for (size_t i = 0; i < length; i++)
    {
        upper[i] = toupper((unsigned char)text[i]);
        if (strchr("ETAOIN", upper[i]) != NULL)
            score++;
    }

    upper[length] = '\0';
    for (size_t i = 0; i < sizeof patterns / sizeof patterns[0]; i++)
    {
        const char *match = upper;
        while ((match = strstr(match, patterns[i])) != NULL)
        {
            score += 3;
            match++;
        }
    }
    return score;
}

void sort(struct Candidate c[])
{
    int max;
    struct Candidate temp;
    for (int i = 0; i < 24; i++)
    {
        max = i;
        for (int j = i + 1; j < 25; j++)
        {
            if (c[j].score > c[max].score)
                max = j;
        }
        temp = c[i];
        c[i] = c[max];
        c[max] = temp;
    }
}

void display(struct Candidate c[], int n)
{
    for (int i = 0; i < n; i++)
    {
        printf("Rank: %d\n", i + 1);
        printf("Key: %d\n", c[i].key);
        printf("Text: %s\n", c[i].text);
        printf("Score: %d\n", c[i].score);
        if (i + 1 < n)
            putchar('\n');
    }
}

void frequency_attack(char text[], int n)
{
    struct Candidate c[25];
    for (int i = 0; i < 25; i++)
    {
        c[i].key = i + 1;
        decrypt(text, c[i].text, c[i].key);
        c[i].score = calculate_score(c[i].text);
    }
    sort(c);
    display(c, n);
}

int main()
{
    char text[100];
    int n;

    if (scanf(" %99[^\n]", text) != 1)
        return 0;
    if (scanf("%d", &n) != 1)
        return 0;
    if (n < 1 || n > 25)
    {
        printf("Invalid number");
        return 0;
    }
    frequency_attack(text, n);
    return 0;
}
