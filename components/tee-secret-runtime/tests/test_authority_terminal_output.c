/* I_Mortal public negative lifecycle tests; no keys, sockets or signing. */
#include "control_authority_reply.h"
#include "control_authority_exchange.h"
#include "control_authority_guarded.h"
#include <stdio.h>
#include <string.h>
int main(void){
 unsigned cases=0;
 for(unsigned used=0;used<2;used++)for(unsigned finished=0;finished<2;finished++){
  struct imortal_control_authority_reply r={.used=used,.finished=finished};
  if(imortal_control_authority_reply_step(&r,NULL)!=-1||!r.used||!r.finished)return 1;
  unsigned char out[120];memset(out,99,sizeof(out));
  if(imortal_control_authority_reply_step(&r,out)!=-1||!r.used||!r.finished)return 2;
  for(unsigned i=0;i<120;i++)if(out[i])return 3;
  r=(struct imortal_control_authority_reply){.used=used,.finished=finished,.steps=77};
  if(imortal_control_authority_reply_step(&r,(void *)&r)!=-1||!r.used||!r.finished||r.steps!=77)return 4;
  cases+=3;
  for(unsigned guarded=0;guarded<2;guarded++){
   struct imortal_control_authority_exchange s={.used=used,.finished=finished,.steps=77};
   int result=guarded?imortal_control_authority_guarded_step(&s,NULL):imortal_control_authority_exchange_step(&s,NULL);
   if(result!=-1||!s.used||!s.finished||s.steps!=77)return 5;
   s=(struct imortal_control_authority_exchange){.used=used,.finished=finished,.steps=77};
   uint64_t *alias=(void *)&s;
   result=guarded?imortal_control_authority_guarded_step(&s,alias):imortal_control_authority_exchange_step(&s,alias);
   if(result!=-1||!s.used||!s.finished||s.steps!=77)return 6;
   s=(struct imortal_control_authority_exchange){.used=used,.finished=finished,.steps=77};
   uint64_t expires=99;
   result=guarded?imortal_control_authority_guarded_step(&s,&expires):imortal_control_authority_exchange_step(&s,&expires);
   if(result!=-1||expires||!s.used||!s.finished||s.steps!=77)return 7;
   cases+=3;
  }
 }
 printf("{\"title\":\"I_Mortal authority terminal output\",\"cases\":%u,\"production_ready\":false}\n",cases);return 0;
}
