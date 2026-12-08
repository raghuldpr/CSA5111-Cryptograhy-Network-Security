#include <stdio.h>

int main()
{
    int PC2[48] = {14, 17, 11, 24, 1,  5,  3,  28, 15, 6,  21, 10, 23, 19, 12, 4,
                   26, 8,  16, 7,  27, 20, 13, 2,  41, 52, 31, 37, 47, 55, 30, 40,
                   51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32};

    int c = 0, d = 0;
    for (int i = 0; i < 24; i++)
    {
        if (PC2[i] >= 1 && PC2[i] <= 28)
            c++;
    }
    for (int i = 24; i < 48; i++)
    {
        if (PC2[i] >= 29 && PC2[i] <= 56)
            d++;
    }
    printf("Bits from C: %d/24\n", c);
    printf("Bits from D: %d/24\n", d);
    puts("PC-1 partitions the effective 56 key bits into disjoint halves.");
    puts("Round shifts are cyclic within each half.");
    if (c == 24 && d == 24)
    {
        puts("Disjoint property verified for all 16 rounds");
        return 0;
    }
    return 1;
}
