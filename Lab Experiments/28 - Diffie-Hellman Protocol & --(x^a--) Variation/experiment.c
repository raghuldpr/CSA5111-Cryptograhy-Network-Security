#include <stdio.h>

int power(int base, int exp, int mod)
{
    int result = 1;
    for (int i = 0; i < exp; i++)
    {
        result = (result * base) % mod;
    }
    return result;
}

int mod_inverse(int a, int m)
{
    for (int i = 1; i < m; i++)
    {
        if ((a * i) % m == 1)
            return i;
    }
    return -1;
}

int main()
{
    int q = 23, a = 5;
    int xa = 3, xb = 4;
    int ya, yb, ka, kb;
    int k, eve, d;

    /* Standard Diffie-Hellman */
    ya = power(a, xa, q);
    yb = power(a, xb, q);
    ka = power(yb, xa, q);
    kb = power(ya, xb, q);

    printf("Standard Diffie-Hellman\n");
    printf("Alice public value: %d\n", ya);
    printf("Bob public value: %d\n", yb);
    printf("Alice shared key: %d\n", ka);
    printf("Bob shared key: %d\n", kb);

    /* Modified Diffie-Hellman */
    ya = power(xa, a, q);
    yb = power(xb, a, q);
    k = (ya * yb) % q;

    printf("\nModified Diffie-Hellman\n");
    printf("Alice public value: %d\n", ya);
    printf("Bob public value: %d\n", yb);
    printf("Shared key: %d\n", k);

    /* Eve finds the shared key */
    eve = (ya * yb) % q;
    printf("\nEve shared key: %d\n", eve);

    /* Eve finds the private numbers */
    d = mod_inverse(a, q - 1);
    if (d != -1)
    {
        printf("Modular inverse: %d\n", d);
        printf("Alice private number: %d\n", power(ya, d, q));
        printf("Bob private number: %d\n", power(yb, d, q));
    }
    else
    {
        printf("Inverse does not exist\n");
    }
    return 0;
}
