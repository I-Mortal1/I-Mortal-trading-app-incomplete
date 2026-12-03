/* I_Mortal portable terminal-output preflight; no transport or authority. */
#ifndef I_MORTAL_CONTROL_TERMINAL_OUTPUT_H
#define I_MORTAL_CONTROL_TERMINAL_OUTPUT_H
#include <stddef.h>
#include <stdint.h>
/* Private in-memory phases only; not wire values or changes to struct layout. */
enum { I_MORTAL_CONTROL_RETIRED=1, I_MORTAL_CONTROL_STAGING=2, I_MORTAL_CONTROL_VERIFYING=3 };
static inline void imortal_control_terminal_clear(void *out,size_t bytes){unsigned char *p=out;for(size_t i=0;i<bytes;i++)p[i]=0;}
static inline int imortal_control_buffers_disjoint(const void *left,size_t left_size,const void *right,size_t right_size){
 uintptr_t a=(uintptr_t)left,b=(uintptr_t)right;
 return left&&right&&a<=UINTPTR_MAX-left_size&&b<=UINTPTR_MAX-right_size&&(a+left_size<=b||b+right_size<=a);
}
/* Internal single-owner helper. Valid stable state/flag/output memory required.
 * Caller supplies its own used/finished members, never wire-selected pointers.
 * Missing/overlapping output retires before output mutation. No attempt reset.
 * This enforces local lifecycle only, not durable replay/currentness or signing. */
static inline int imortal_control_terminal_output(void *state,size_t size,unsigned *used,unsigned *finished,void *out,size_t bytes){
 if(!state){if(out)imortal_control_terminal_clear(out,bytes);return 0;}
 if(!imortal_control_buffers_disjoint(state,size,out,bytes)){
  *used=1;*finished=1;return 0;
 }
 imortal_control_terminal_clear(out,bytes);
 if(!*used||*finished){*used=1;*finished=1;return 0;}
 return 1;
}
#endif
