#include <stdio.h>
#include <math.h>

int main()
{
    double total = 1, unique;
    double power1, power2;

    for (int i = 1; i <= 25; i++)
        total = total * i;

    /* Five cyclic row offsets and five cyclic column offsets. */
    unique = total / 25;
    power1 = log2(total);
    power2 = log2(unique);

    printf("Total keys: %.5e\n", total);
    printf("Approximate power: 2^%.0f\n", power1);
    printf("Unique keys: %.5e\n", unique);
    printf("Approximate power: 2^%.0f\n", power2);
    return 0;
}
