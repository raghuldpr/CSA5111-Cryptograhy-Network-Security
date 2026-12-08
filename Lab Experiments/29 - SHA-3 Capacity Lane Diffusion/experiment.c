#include <stdio.h>
#include <stdint.h>

void theta(uint64_t state[5][5])
{
    uint64_t parity[5] = {0}, delta[5];

    for (int x = 0; x < 5; x++)
        for (int y = 0; y < 5; y++)
            parity[x] ^= state[y][x];

    for (int x = 0; x < 5; x++)
    {
        uint64_t v = parity[(x + 1) % 5];
        delta[x] = parity[(x + 4) % 5] ^ ((v << 1) | (v >> 63));
    }

    for (int y = 0; y < 5; y++)
        for (int x = 0; x < 5; x++)
            state[y][x] ^= delta[x];
}

int count_zero_capacity(uint64_t state[5][5])
{
    int zero = 0;
    for (int i = 16; i < 25; i++)
        if (state[i / 5][i % 5] == 0)
            zero++;
    return zero;
}

int main(void)
{
    uint64_t example[5][5] = {0}, cancellation[5][5] = {0};

    for (int i = 0; i < 16; i++)
        example[i / 5][i % 5] = UINT64_C(1) << i;

    /* Four 1s in column 0. In each other column, 1 XOR 2 XOR 3 is zero. */
    for (int i = 0; i < 16; i++)
        cancellation[i / 5][i % 5] = (i % 5 == 0) ? 1 : i / 5 + 1;

    printf("Distinct-bit example, zero lanes before theta: %d\n",
           count_zero_capacity(example));
    theta(example);
    printf("Distinct-bit example, zero lanes after one theta: %d\n",
           count_zero_capacity(example));
    theta(cancellation);
    printf("Zero-parity example, zero lanes after one theta: %d\n",
           count_zero_capacity(cancellation));
    puts("Zero column parities make theta leave the entire second state unchanged.");
    return 0;
}
