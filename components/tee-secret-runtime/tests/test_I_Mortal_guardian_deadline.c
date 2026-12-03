/* I_Mortal public clock-double fixture. No actual group, timer or authority. */
#define _GNU_SOURCE
#include "receiver_guardian_deadline.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
static struct timespec tick;
static unsigned calls,fail_clock,hook;
static struct imortal_receiver_guardian_deadline *target;
static uint8_t *external_binding;
int __wrap_clock_gettime(clockid_t clock,struct timespec *out){
 assert(clock==CLOCK_BOOTTIME);calls++;
 unsigned action=hook;hook=0;
 if(action==1)imortal_receiver_guardian_deadline_retire(target);
 if(action==2)assert(!imortal_receiver_guardian_deadline_current(target));
 if(action==3)target->busy=0;
 if(action==4)target->group_binding[0]^=1;
 if(action==5)target->deadline_ns++;
 if(action==6)target->last_ns++;
 if(action==7)external_binding[0]^=1;
 if(action==8)target->owner++;
 if(fail_clock)return -1;
 *out=tick;return 0;
}
int main(void){
 unsigned checks=0;
 for(unsigned mode=0;mode<32;mode++){
  struct imortal_receiver_guardian_deadline s={0},before;
  uint8_t binding[32]={7},other[32]={8};
  tick=(struct timespec){100,0};calls=fail_clock=hook=0;target=&s;external_binding=binding;
  if(mode==5){memset(binding,0,32);assert(!imortal_receiver_guardian_deadline_arm(&s,1000,binding)&&s.used&&s.retired);goto passed;}
  if(mode==6||mode==7){assert(!imortal_receiver_guardian_deadline_arm(&s,mode==6?0:60001,binding)&&s.used&&s.retired);goto passed;}
  if(mode==9){assert(!imortal_receiver_guardian_deadline_arm(NULL,1000,binding)&&!calls);goto passed;}
  if(mode==10){before=s;assert(!imortal_receiver_guardian_deadline_arm(&s,1000,NULL)&&!memcmp(&s,&before,sizeof(s))&&!calls);goto passed;}
  if(mode==11){s.group_binding[0]=7;before=s;assert(!imortal_receiver_guardian_deadline_arm(&s,1000,s.group_binding)&&!memcmp(&s,&before,sizeof(s))&&!calls);goto passed;}
  if(mode==16||mode==17||mode==18||mode==19){
   if(mode==16)tick.tv_sec=-1;
   if(mode==17)tick.tv_nsec=1000000000L;
   if(mode==18)tick.tv_sec=LLONG_MAX;
   if(mode==19)tick=(struct timespec){18446744073LL,709551600L};
   assert(!imortal_receiver_guardian_deadline_arm(&s,1000,binding)&&s.used&&s.retired&&!s.deadline_ns);goto passed;
  }
  if(mode==21){assert(!imortal_receiver_guardian_deadline_current(NULL));imortal_receiver_guardian_deadline_retire(NULL);assert(!imortal_receiver_guardian_deadline_take_stop(NULL,binding)&&!calls);goto passed;}
  if(mode==23){hook=1;assert(!imortal_receiver_guardian_deadline_arm(&s,1000,binding)&&s.retired&&!s.group_binding[0]&&calls==1);goto passed;}
  if(mode==25||mode==31){hook=mode==25?3:8;assert(!imortal_receiver_guardian_deadline_arm(&s,1000,binding)&&s.retired&&s.integrity_failed);goto passed;}
  assert(imortal_receiver_guardian_deadline_arm(&s,mode==8?60000:1000,binding));
  uint64_t deadline=s.deadline_ns;
  if(mode==0){assert(imortal_receiver_guardian_deadline_current(&s));assert(!imortal_receiver_guardian_deadline_take_stop(&s,binding)&&!s.stop_taken);}
  if(mode==1){tick.tv_sec=101;assert(!imortal_receiver_guardian_deadline_current(&s));assert(imortal_receiver_guardian_deadline_take_stop(&s,binding)&&!imortal_receiver_guardian_deadline_take_stop(&s,binding));}
  if(mode==2){tick.tv_nsec=999999999L;assert(imortal_receiver_guardian_deadline_current(&s)&&s.deadline_ns==deadline);}
  if(mode==3){tick.tv_sec=99;assert(!imortal_receiver_guardian_deadline_current(&s));tick.tv_sec=100;assert(!imortal_receiver_guardian_deadline_current(&s)&&s.retired);}
  if(mode==4){fail_clock=1;assert(!imortal_receiver_guardian_deadline_current(&s));fail_clock=0;assert(!imortal_receiver_guardian_deadline_current(&s));}
  if(mode==8){assert(deadline==UINT64_C(160000000000));tick.tv_sec=160;assert(imortal_receiver_guardian_deadline_take_stop(&s,binding));}
  if(mode==12){imortal_receiver_guardian_deadline_retire(&s);assert(!imortal_receiver_guardian_deadline_take_stop(&s,other)&&!s.stop_taken);assert(imortal_receiver_guardian_deadline_take_stop(&s,binding));}
  if(mode==13){binding[0]=9;assert(s.group_binding[0]==7);imortal_receiver_guardian_deadline_retire(&s);assert(!imortal_receiver_guardian_deadline_take_stop(&s,binding));binding[0]=7;assert(imortal_receiver_guardian_deadline_take_stop(&s,binding));}
  if(mode==14){assert(!imortal_receiver_guardian_deadline_arm(&s,60000,binding)&&s.deadline_ns==deadline);}
  if(mode==15){imortal_receiver_guardian_deadline_retire(&s);assert(!imortal_receiver_guardian_deadline_current(&s)&&imortal_receiver_guardian_deadline_take_stop(&s,binding));}
  if(mode==20){s.owner++;unsigned previous=calls;assert(!imortal_receiver_guardian_deadline_current(&s)&&s.retired&&calls==previous);assert(!imortal_receiver_guardian_deadline_take_stop(&s,binding));}
  if(mode==22){s.busy=1;unsigned previous=calls;assert(!imortal_receiver_guardian_deadline_current(&s)&&s.retired&&calls==previous);s.busy=0;assert(imortal_receiver_guardian_deadline_take_stop(&s,binding));}
  if(mode==24){hook=2;assert(!imortal_receiver_guardian_deadline_current(&s)&&s.retired);assert(imortal_receiver_guardian_deadline_take_stop(&s,binding));}
  if(mode==26||mode==28||mode==29){hook=mode==26?4:mode==28?5:6;assert(!imortal_receiver_guardian_deadline_current(&s)&&s.retired&&s.integrity_failed);assert(!imortal_receiver_guardian_deadline_take_stop(&s,binding));}
  if(mode==27||mode==30){tick.tv_sec=101;hook=mode==27?4:7;assert(!imortal_receiver_guardian_deadline_take_stop(&s,binding)&&s.retired&&s.integrity_failed&&!s.stop_taken);uint8_t changed[32];memcpy(changed,s.group_binding,32);assert(!imortal_receiver_guardian_deadline_take_stop(&s,changed)&&!s.stop_taken);}
passed:
  checks++;
 }
 printf("%u\n",checks);return 0;
}
