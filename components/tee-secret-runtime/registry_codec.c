#include "registry_adapter.h"
#include <openssl/evp.h>
#include <string.h>
struct cursor {const unsigned char *at,*end;};
static int literal(struct cursor *c,const char *text){
    size_t n=strlen(text);if((size_t)(c->end-c->at)<n||memcmp(c->at,text,n))return 0;c->at+=n;return 1;
}
static int hex32(struct cursor *c,unsigned char out[32]){
    if(c->end-c->at<64)return 0;
    for(unsigned i=0;i<32;i++){
        unsigned value=0;
        for(unsigned j=0;j<2;j++){unsigned char ch=*c->at++;if(ch>='0'&&ch<='9')value=value*16+ch-'0';
            else if(ch>='a'&&ch<='f')value=value*16+ch-'a'+10;else return 0;}
        out[i]=(unsigned char)value;
    }
    return 1;
}
static int number(struct cursor *c,uint64_t *out){
    if(c->at==c->end||*c->at<'0'||*c->at>'9')return 0;
    int zero=*c->at=='0';uint64_t n=0;unsigned digits=0;
    while(c->at<c->end&&*c->at>='0'&&*c->at<='9'){
        unsigned v=*c->at++-'0';if(++digits>19||n>((uint64_t)INT64_MAX-v)/10)return 0;n=n*10+v;
    }
    if(zero&&digits!=1)return 0;
    *out=n;return 1;
}
int imortal_registry_decode(const unsigned char *raw,size_t length,struct imortal_registry_receipt *out){
    if(!out)return 0;
    unsigned char snapshot[IMORTAL_REGISTRY_RESPONSE_MAX];
    if(!raw||!length||length>sizeof(snapshot)){memset(out,0,sizeof(*out));return 0;}
    memcpy(snapshot,raw,length);memset(out,0,sizeof(*out));
    struct cursor c={snapshot,snapshot+length};struct imortal_registry_receipt receipt={0};
    if(!literal(&c,"{\"payload\":{\"action\":\""))return 0;
    if(literal(&c,"commit"))receipt.action=1;
    else if(literal(&c,"current"))receipt.action=2;
    else if(literal(&c,"revoke"))receipt.action=3;
    else return 0;
    if(!literal(&c,"\",\"engine_binding\":\"")||!hex32(&c,receipt.engine_binding)||
       !literal(&c,"\",\"expires_at\":")||!number(&c,&receipt.expires_at)||
       !literal(&c,",\"issued_at\":")||!number(&c,&receipt.issued_at)||
       !literal(&c,",\"nonce\":\"")||!hex32(&c,receipt.nonce)||
       !literal(&c,"\",\"protocol\":\"imortal-native-reference-receipt-v1\",\"request_digest\":\"")||
       !hex32(&c,receipt.request_digest)||!literal(&c,"\",\"result\":true},\"signature\":\""))return 0;
    if(c.end-c.at!=88)return 0; /* exactly 86 base64url characters and closing quote/brace */
    unsigned char encoded[89],decoded[66],canonical[89];
    for(unsigned i=0;i<86;i++){
        unsigned char ch=c.at[i];
        if(!((ch>='A'&&ch<='Z')||(ch>='a'&&ch<='z')||(ch>='0'&&ch<='9')||ch=='-'||ch=='_'))return 0;
        encoded[i]=ch=='-'?'+':ch=='_'?'/':ch;
    }
    encoded[86]=encoded[87]='=';encoded[88]=0;
    if(EVP_DecodeBlock(decoded,encoded,88)!=66||EVP_EncodeBlock(canonical,decoded,64)!=88)return 0;
    for(unsigned i=0;i<86;i++){unsigned char ch=canonical[i]=='+'?'-':canonical[i]=='/'?'_':canonical[i];if(ch!=c.at[i])return 0;}
    c.at+=86;if(!literal(&c,"\"}")||c.at!=c.end)return 0;
    memcpy(receipt.signature,decoded,64);receipt.result=1;*out=receipt;return 1;
}
