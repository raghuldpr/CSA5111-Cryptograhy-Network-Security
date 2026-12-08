# Experiment 09 — Playfair PT-109 Decryption

## Question

Write a C program to decrypt the PT-109 message received in Playfair code: `KXJEY UREBE ZWEHE WRYTU HEYFS KREHE GOYFI WTTTU OLKSY CAJPO BOTEI ZONTX BYBNT GONEY CUZWR GDSON SXBOU YWRHE BAAHY USEDQ`.

The CNS Lab notes supply the keyword ROYAL NEW ZEALAND NAVY. The program merges I/J and leaves a TT digraph literal, as directed by the textbook exercise. This yields BLACKETT and MERESU COVE with the supplied ciphertext. [Textbook exercise 3.9](https://oss0-cdn.changxianggu.com/book/chapter/35_9787121389597.pdf#page=27)

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
KXJEY UREBE ZWEHE WRYTU HEYFS KREHE GOYFI WTTTU OLKSY CAJPO BOTEI ZONTX BYBNT GONEY CUZWR GDSON SXBOU YWRHE BAAHY USEDQ
```

## Sample output

```text
Playfair Matrix:
R O Y A L
N E W Z D
V B C F G
H I K M P
Q S T U X
Raw plaintext: PTBOATONEOWENINELOSTINACTIONINBLACKETTSTRAITTWOMILESSWMERESUCOVEXCREWOFTWELVEXREQUESTANYINFORMATIONX
```
