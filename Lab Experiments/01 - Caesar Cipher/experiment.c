#include<stdio.h>
#include<ctype.h>

void encrypt(char text[],char result[],int k)
{
    int i;
    for(i=0;text[i]!='\0';i++)
    {
        char ch=text[i];

        if(isupper((unsigned char)ch))
            result[i]=(ch-'A'+k)%26+'A';
        else if(islower((unsigned char)ch))
            result[i]=(ch-'a'+k)%26+'a';
        else
            result[i]=ch;
    }
    result[i]='\0';
}

void decrypt(char text[],char result[],int k)
{
    int i;
    for(i=0;text[i]!='\0';i++)
    {
        char ch=text[i];

        if(isupper((unsigned char)ch))
            result[i]=(ch-'A'-k+26)%26+'A';
        else if(islower((unsigned char)ch))
            result[i]=(ch-'a'-k+26)%26+'a';
        else
            result[i]=ch;
    }
    result[i]='\0';
}

int main(void)
{
    char text[100],result[100],decrypted[100];
    int k;

    if(scanf(" %99[^\n]",text)!=1 || scanf("%d",&k)!=1)
        return 1;

    if(k<1 || k>25)
    {
        printf("Invalid key");
        return 0;
    }

    encrypt(text,result,k);
    decrypt(result,decrypted,k);

    printf("Encrypted text: %s\n",result);
    printf("Decrypted text: %s\n",decrypted);

    return 0;
}
