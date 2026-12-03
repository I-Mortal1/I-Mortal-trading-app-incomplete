/* I_Mortal portable public output guard checks; no OS/signing capabilities. */
#include "control_terminal_output.h"
#include <stdio.h>
struct state {unsigned used,finished,marker;};
int main(void){
 unsigned cases=0;
 for(unsigned used=0;used<2;used++)for(unsigned finished=0;finished<4;finished++){
  struct state s={used,finished,77};uint64_t out=99;
  int result=imortal_control_terminal_output(&s,sizeof(s),&s.used,&s.finished,&out,sizeof(out));
  if(result!=(used&&!finished)||out||s.marker!=77)return 1;
  if(!result&&(!s.used||!s.finished))return 2;
  s=(struct state){used,finished,77};
  if(imortal_control_terminal_output(&s,sizeof(s),&s.used,&s.finished,NULL,8)||!s.used||!s.finished||s.marker!=77)return 3;
  if(imortal_control_terminal_output(&s,sizeof(s),&s.used,&s.finished,&out,8))return 4;
  s=(struct state){used,finished,77};
  if(imortal_control_terminal_output(&s,sizeof(s),&s.used,&s.finished,&s,8)||!s.used||!s.finished||s.marker!=77)return 5;
  cases+=4;
 }
 uint64_t out=99;
 if(imortal_control_terminal_output(NULL,0,NULL,NULL,&out,8)||out)return 6;
 if(imortal_control_terminal_output(NULL,0,NULL,NULL,NULL,8))return 7;
 cases+=2;
 printf("{\"title\":\"I_Mortal portable terminal output\",\"cases\":%u,\"production_ready\":false}\n",cases);return 0;
}
