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

int gcd(int a, int b)
{
    while (b != 0)
    {
        int t = a % b;
        a = b;
        b = t;
    }
    return a;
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
    int n1 = 77, n2 = 91, e1 = 7, e2 = 5;
    int p = gcd(n1, n2);
    if (p == 1 || p == n1 || p == n2)
    {
        printf("No usable shared factor\n");
        return 0;
    }
    int q1 = n1 / p, q2 = n2 / p;
    int phi1 = (p - 1) * (q1 - 1);
    int phi2 = (p - 1) * (q2 - 1);
    int d1 = inverse(e1, phi1);
    int d2 = inverse(e2, phi2);
    if (d1 == -1 || d2 == -1)
        return 1;
    int c1 = power(4, e1, n1), c2 = power(4, e2, n2);
    printf("Common prime=%d\n", p);
    printf("Other primes=%d %d\n", q1, q2);
    printf("Private exponents=%d %d\n", d1, d2);
    printf("Ciphertext blocks=%d %d\n", c1, c2);
    printf("Recovered blocks=%d %d\n", power(c1, d1, n1), power(c2, d2, n2));
    return 0;
}
