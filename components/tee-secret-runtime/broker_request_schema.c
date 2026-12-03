#include "broker_request_schema.h"
#include <string.h>

static int lower_alnum(uint8_t c){return (c>='a'&&c<='z')||(c>='0'&&c<='9');}
static int page_char(uint8_t c){return lower_alnum(c)||(c>='A'&&c<='Z')||c=='_'||c=='-';}
static int exact(const uint8_t *value,size_t size,const char *literal,size_t expected){
    return size==expected&&!memcmp(value,literal,expected);
}
static int field_key(const uint8_t *bytes,size_t length,size_t *position){
    static const char *const keys[]={"protocol","request_id","operation","catalog_id","page_token"};
    static const size_t sizes[]={8,10,9,10,10};
    if(*position>=length||bytes[*position]!='"')return -1;
    for(unsigned i=0;i<5;i++){
        size_t needed=sizes[i]+3;
        if(needed<=length-*position&&!memcmp(bytes+*position+1,keys[i],sizes[i])&&
           bytes[*position+1+sizes[i]]=='"'&&bytes[*position+2+sizes[i]]==':'){
            *position+=needed;return (int)i;
        }
    }
    return -1;
}
static int field_value(int key,const uint8_t *value,size_t size){
    if(key==0)return exact(value,size,"imortal-public-market-request-v1",sizeof("imortal-public-market-request-v1")-1);
    if(key==2)return exact(value,size,"market-page",sizeof("market-page")-1);
    if(key==1){
        if(size!=32)return 0;
        for(size_t i=0;i<size;i++)if(!((value[i]>='0'&&value[i]<='9')||(value[i]>='a'&&value[i]<='f')))return 0;
        return 1;
    }
    if(key==3){
        if(size<1||size>64||!lower_alnum(value[0]))return 0;
        for(size_t i=1;i<size;i++)if(!lower_alnum(value[i])&&value[i]!='_'&&value[i]!='-')return 0;
        return 1;
    }
    if(key==4){
        if(size>128)return 0;
        for(size_t i=0;i<size;i++)if(!page_char(value[i]))return 0;
        return 1;
    }
    return 0;
}

static int request_id_matches(const uint8_t *ascii,const uint8_t expected[16]){
    static const uint8_t hex[]="0123456789abcdef";
    unsigned difference=0;
    for(unsigned i=0;i<16;i++){
        difference|=(unsigned)(ascii[2*i]^hex[expected[i]>>4]);
        difference|=(unsigned)(ascii[2*i+1]^hex[expected[i]&15]);
    }
    return difference==0;
}

static int schema_check(const uint8_t *payload,size_t length,const uint8_t expected_request_id[16]){
    if(!payload||length<1||length>I_MORTAL_BROKER_FRAME_PAYLOAD_MAX)return 0;
    uint8_t bytes[I_MORTAL_BROKER_FRAME_PAYLOAD_MAX];memcpy(bytes,payload,length);
    size_t position=0;unsigned seen=0;
    if(bytes[position++]!='{')return 0;
    for(unsigned field=0;field<5;field++){
        int key=field_key(bytes,length,&position);
        if(key<0||(seen&(1U<<(unsigned)key)))return 0;
        seen|=1U<<(unsigned)key;
        if(position>=length||bytes[position++]!='"')return 0;
        size_t start=position;
        while(position<length&&bytes[position]!='"'){
            uint8_t c=bytes[position];
            if(c=='\\'||c<0x20||c>0x7e||position-start>=128)return 0;
            position++;
        }
        if(position>=length||!field_value(key,bytes+start,position-start))return 0;
        if(key==1&&expected_request_id&&!request_id_matches(bytes+start,expected_request_id))return 0;
        position++;
        if(position>=length||bytes[position++]!=(field==4?'}':','))return 0;
    }
    return seen==31U&&position==length;
}

int imortal_broker_request_schema_check(const uint8_t *payload,size_t length){
    return schema_check(payload,length,NULL);
}

int imortal_broker_typed_request_frame_check(const uint8_t *frame,size_t length,
                                          const uint8_t expected_frame_sha256[32]){
    if(!frame||!expected_frame_sha256||length<=I_MORTAL_BROKER_FRAME_HEADER||
       length>I_MORTAL_BROKER_FRAME_MAX)return 0;
    uint8_t pin[32],snapshot[I_MORTAL_BROKER_FRAME_MAX];
    memcpy(pin,expected_frame_sha256,sizeof(pin));memcpy(snapshot,frame,length);
    if(!imortal_broker_request_frame_check(snapshot,length,pin))return 0;
    return imortal_broker_request_schema_check(snapshot+I_MORTAL_BROKER_FRAME_HEADER,
                                              length-I_MORTAL_BROKER_FRAME_HEADER);
}

int imortal_broker_claimed_request_frame_check(const uint8_t *frame,size_t length,
                                             const struct imortal_receiver_message *expected){
    if(!frame||!expected||length<=I_MORTAL_BROKER_FRAME_HEADER||length>I_MORTAL_BROKER_FRAME_MAX)return 0;
    const struct imortal_receiver_message message=*expected;
    unsigned nonzero=0;for(unsigned i=0;i<16;i++)nonzero|=message.request_id[i];
    if(!nonzero)return 0;
    uint8_t snapshot[I_MORTAL_BROKER_FRAME_MAX];memcpy(snapshot,frame,length);
    if(!imortal_broker_request_frame_check(snapshot,length,message.frame_sha256))return 0;
    return schema_check(snapshot+I_MORTAL_BROKER_FRAME_HEADER,
                        length-I_MORTAL_BROKER_FRAME_HEADER,message.request_id);
}
