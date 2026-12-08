# Experiment 12 — Hill Cipher Encryption & Decryption

## Question

Write a C program to encrypt `"meet me at the usual place at ten rather than eight oclock"` using the Hill cipher with key `[,]`, **(a)** showing calculations and result, and **(b)** showing calculations for corresponding decryption.

**Recovered assumption.** The supplied list renders the key as [,]. The CNS Lab notes and textbook specify [[9,4],[5,7]]. The program uses A = 0, strips spaces and pads the odd-length message with X. [Textbook exercise 3.14](https://oss0-cdn.changxianggu.com/book/chapter/35_9787121389597.pdf#page=27)

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
meet me at the usual place at ten rather than eight oclock
```

## Sample output

```text
Prepared plaintext: MEETMEATTHEUSUALPLACEATTENRATHERTHANEIGHTOCLOCKX
Encryption with [[9,4],[5,7]]
ME: (124, 88) mod 26 -> UK
ET: (112, 153) mod 26 -> IX
ME: (124, 88) mod 26 -> UK
AT: (76, 133) mod 26 -> YD
TH: (199, 144) mod 26 -> RO
EU: (116, 160) mod 26 -> ME
SU: (242, 230) mod 26 -> IW
AL: (44, 77) mod 26 -> SZ
PL: (179, 152) mod 26 -> XW
AC: (8, 14) mod 26 -> IO
EA: (36, 20) mod 26 -> KU
TT: (247, 228) mod 26 -> NU
EN: (88, 111) mod 26 -> KH
RA: (153, 85) mod 26 -> XH
TH: (199, 144) mod 26 -> RO
ER: (104, 139) mod 26 -> AJ
TH: (199, 144) mod 26 -> RO
AN: (52, 91) mod 26 -> AN
EI: (68, 76) mod 26 -> QY
GH: (82, 79) mod 26 -> EB
TO: (227, 193) mod 26 -> TL
CL: (62, 87) mod 26 -> KJ
OC: (134, 84) mod 26 -> EG
KX: (182, 211) mod 26 -> AD
Ciphertext: UKIXUKYDROMEIWSZXWIOKUNUKHXHROAJROANQYEBTLKJEGAD
Decryption with [[5,12],[15,25]]
UK: (220, 550) mod 26 -> ME
IX: (316, 695) mod 26 -> ET
UK: (220, 550) mod 26 -> ME
YD: (156, 435) mod 26 -> AT
RO: (253, 605) mod 26 -> TH
ME: (108, 280) mod 26 -> EU
IW: (304, 670) mod 26 -> SU
SZ: (390, 895) mod 26 -> AL
XW: (379, 895) mod 26 -> PL
IO: (208, 470) mod 26 -> AC
KU: (290, 650) mod 26 -> EA
NU: (305, 695) mod 26 -> TT
KH: (134, 325) mod 26 -> EN
XH: (199, 520) mod 26 -> RA
RO: (253, 605) mod 26 -> TH
AJ: (108, 225) mod 26 -> ER
RO: (253, 605) mod 26 -> TH
AN: (156, 325) mod 26 -> AN
QY: (368, 840) mod 26 -> EI
EB: (32, 85) mod 26 -> GH
TL: (227, 560) mod 26 -> TO
KJ: (158, 375) mod 26 -> CL
EG: (92, 210) mod 26 -> OC
AD: (36, 75) mod 26 -> KX
Recovered: MEETMEATTHEUSUALPLACEATTENRATHERTHANEIGHTOCLOCKX
```
