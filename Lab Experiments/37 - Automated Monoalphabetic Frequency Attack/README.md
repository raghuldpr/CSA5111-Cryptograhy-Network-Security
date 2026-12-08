# Experiment 37 — Automated Monoalphabetic Frequency Attack

## Question

Duplicate of Experiment 16. Full working question follows.

Write a C program that performs a letter frequency attack on any monoalphabetic substitution cipher without human intervention, outputting plaintexts in rough order of likelihood (with an option for the top 10).

Enter ciphertext of up to 99 characters, then the desired number of candidates. The program ranks a frequency-based mapping and its single-swap alternatives using common letter patterns. The scores are heuristic, especially for short inputs.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
VITF ZIT VTQZITK OL HSTQLQFZ ZIT HTGHST OF ZIT ZGVF UQZITK OF ZIT DQKATZ QFR LIQKT ZITOK LZGKOTL.
10
```

## Sample output

```text
Enter ciphertext: Number of possible plaintexts: 
Rank: 1
Text: LHEI THE LEOTHEN AS DCEOSOIT THE DERDCE AI THE TRLI FOTHEN AI THE UONWET OIM SHONE THEAN STRNAES.
Score: 55

Rank: 2
Text: LANI TAN LNOTANE HS DCNOSOIT TAN DNRDCN HI TAN TRLI FOTANE HI TAN UOEWNT OIM SAOEN TANHE STREHNS.
Score: 18

Rank: 3
Text: LAEI NAE LEONAET HS DCEOSOIN NAE DERDCE HI NAE NRLI FONAET HI NAE UOTWEN OIM SAOTE NAEHT SNRTHES.
Score: 11

Rank: 4
Text: LAEI TAE LENTAEO HS DCENSNIT TAE DERDCE HI TAE TRLI FNTAEO HI TAE UNOWET NIM SANOE TAEHO STROHES.
Score: 9

Rank: 5
Text: LAIE TAI LIOTAIN HS DCIOSOET TAI DIRDCI HE TAI TRLE FOTAIN HE TAI UONWIT OEM SAONI TAIHN STRNHIS.
Score: 8

Rank: 6
Text: LOEI TOE LEATOEN HS DCEASAIT TOE DERDCE HI TOE TRLI FATOEN HI TOE UANWET AIM SOANE TOEHN STRNHES.
Score: 8

Rank: 7
Text: LAEO TAE LEITAEN HS DCEISIOT TAE DERDCE HO TAE TRLO FITAEN HO TAE UINWET IOM SAINE TAEHN STRNHES.
Score: 8

Rank: 8
Text: LIEA TIE LEOTIEN HS DCEOSOAT TIE DERDCE HA TIE TRLA FOTIEN HA TIE UONWET OAM SIONE TIEHN STRNHES.
Score: 7

Rank: 9
Text: LAEU TAE LEOTAEN HS DCEOSOUT TAE DERDCE HU TAE TRLU FOTAEN HU TAE IONWET OUM SAONE TAEHN STRNHES.
Score: 7

Rank: 10
Text: LATI EAT LTOEATN HS DCTOSOIE EAT DTRDCT HI EAT ERLI FOEATN HI EAT UONWTE OIM SAONT EATHN SERNHTS.
Score: 6
```
