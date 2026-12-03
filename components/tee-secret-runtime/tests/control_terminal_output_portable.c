/* I_Mortal portable guard compilation only, never native authority admission. */
#include "control_terminal_output.h"
int I_Mortal_public_terminal_output_probe(void *state,size_t size,unsigned *used,unsigned *finished,void *out,size_t bytes){
 return imortal_control_terminal_output(state,size,used,finished,out,bytes);
}
