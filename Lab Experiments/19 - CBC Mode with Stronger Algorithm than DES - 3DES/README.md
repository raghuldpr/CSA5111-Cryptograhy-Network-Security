# Experiment 19 — CBC Mode with Stronger Algorithm than DES / 3DES

## Question

Write a C program for encryption in CBC mode using an algorithm stronger than DES (such as 3DES), and determine which to choose: **(a)** for security and **(b)** for performance.

The program uses PKCS#7 padding. AES is the security choice here and is typically faster with hardware acceleration. One DES pass is cheaper than three DES passes. The lab keys and zero IVs make the examples reproducible. OpenSSL must have AES and three-key 3DES enabled. [NIST TDEA withdrawal](https://csrc.nist.gov/pubs/sp/800/67/r2/final)

## Build and run

Requires OpenSSL 3.x development headers and libcrypto (Ubuntu/Debian package libssl-dev).

```sh
cc -std=c11 -Wall -Wextra experiment.c -lcrypto -o experiment
./experiment
```

## Sample input

No standard input. The message HELLO CBC MODE, fixed lab keys and zero IVs.

## Sample output

```text
AES-128-CBC
Ciphertext: EF16EE493D450C0B405DFB07EF774C92
Recovered: HELLO CBC MODE
Three-key 3DES-CBC
Ciphertext: 58C92AD78F08ADEFBAA45317BB1F43F4
Recovered: HELLO CBC MODE
Security choice: AES. DES and 3DES are legacy.
Performance choice: AES on systems with AES acceleration.
One DES pass costs less than the three passes of 3DES.
```
