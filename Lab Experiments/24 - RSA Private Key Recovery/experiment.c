#include <stdio.h>

int power(int b, int e, int n)
{
    int r = 1;
    while (e > 0)
    {
        if (e % 2 == 1)
            r = r * b % n;
        b = b * b % n;
        e = e / 2;
    }
    return r;
}

int inverse(int a, int m)
{
    int r0 = m, r1 = a, t0 = 0, t1 = 1;
    while (r1 != 0)
    {
        int q = r0 / r1;
        int r = r0 - q * r1;
        int t = t0 - q * t1;
        r0 = r1;
        r1 = r;
        t0 = t1;
        t1 = t;
    }
    if (r0 != 1)
        return -1;
    return (t0 % m + m) % m;
}

int main()
{
    int n = 3599, e = 31, p = 0, q = 0;
    for (int i = 2; i <= n / i; i++)
    {
        if (n % i == 0)
        {
            p = i;
            q = n / i;
            break;
        }
    }
    if (p == 0)
        return 1;
    int phi = (p - 1) * (q - 1);
    int d = inverse(e, phi);
    if (d == -1)
        return 1;
    int c = power(42, e, n);
    printf("p=%d q=%d\n", p, q);
    printf("phi=%d d=%d\n", phi, d);
    printf("Ciphertext=%d\n", c);
    printf("Recovered=%d\n", power(c, d, n));
    return 0;
}
