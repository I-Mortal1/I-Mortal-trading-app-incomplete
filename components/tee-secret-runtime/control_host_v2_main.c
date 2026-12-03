/* Dedicated V2 entry. No default/weak production enrollment adapter.
 * Test adapters must never be linked into release images. */
#include "control_host_v2.h"
int main(int argc,char **argv){return imortal_control_host_v2_entry(argc,argv);}
