#include "broker_request_frame.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

static int digest(const uint8_t *bytes,size_t length,uint8_t out[32]){
    unsigned size=0;
    return EVP_Digest(bytes,length,out,&size,EVP_sha256(),NULL)==1&&size==32;
}

int imortal_broker_request_frame_check(const uint8_t *frame,size_t length,
                                     const uint8_t expected_frame_sha256[32]){
    if(!frame||!expected_frame_sha256||length<=I_MORTAL_BROKER_FRAME_HEADER||
       length>I_MORTAL_BROKER_FRAME_MAX)return 0;
    uint8_t pin[32],snapshot[I_MORTAL_BROKER_FRAME_MAX],actual[32];
    const uint8_t zero[32]={0};
    memcpy(pin,expected_frame_sha256,sizeof(pin));
    if(!CRYPTO_memcmp(pin,zero,sizeof(pin)))return 0;
    /* Native caller must exclusively own immutable frame storage; copying does
     * not make a concurrent untrusted mutation or later write safe. */
    memcpy(snapshot,frame,length);
    if(memcmp(snapshot,"IMBK0001",8))return 0;
    uint32_t payload=((uint32_t)snapshot[8]<<24)|((uint32_t)snapshot[9]<<16)|
                     ((uint32_t)snapshot[10]<<8)|(uint32_t)snapshot[11];
    if(payload<1||payload>I_MORTAL_BROKER_FRAME_PAYLOAD_MAX||
       length!=I_MORTAL_BROKER_FRAME_HEADER+(size_t)payload)return 0;
    if(!digest(snapshot,length,actual)||CRYPTO_memcmp(actual,pin,sizeof(pin)))return 0;
    if(!digest(snapshot+I_MORTAL_BROKER_FRAME_HEADER,payload,actual)||
       CRYPTO_memcmp(actual,snapshot+12,sizeof(actual)))return 0;
    return 1;
}
