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

int recover_factor(int n, int e, int d)
{
    int r = e * d - 1;
    if (r <= 0 || r % 2 != 0)
        return -1;
    while (r % 2 == 0)
        r /= 2;

    for (int a = 2; a < n; a++)
    {
        int g = gcd(a, n);
        if (g > 1 && g < n)
            return g;
        if (g != 1)
            continue;

        int x = power(a, r, n);
        if (x == 1 || x == n - 1)
            continue;

        for (int j = r; j < e * d - 1; j *= 2)
        {
            int y = x * x % n;
            if (y == 1)
            {
                g = gcd(x - 1, n);
                if (g > 1 && g < n)
                    return g;
                break;
            }
            if (y == n - 1)
                break;
            x = y;
        }
    }
    return -1;
}

int main()
{
    int n = 3599, e = 31, d = 3031;
    int p = recover_factor(n, e, d);
    if (p == -1)
    {
        printf("Factor recovery failed\n");
        return 1;
    }
    int q = n / p;
    int phi = (p - 1) * (q - 1);
    int new_e = 17;
    int new_d = inverse(new_e, phi);
    printf("Recovered factors=%d %d\n", p, q);
    printf("phi=%d\n", phi);
    printf("New e=%d New d=%d\n", new_e, new_d);
    if (new_d < 0)
        return 1;
    int new_cipher = power(42, new_e, n);
    int recovered = power(new_cipher, new_d, n);
    printf("New ciphertext=%d; recovered plaintext=%d\n", new_cipher, recovered);
    puts("Reusing modulus is unsafe");
    return recovered != 42;
}
