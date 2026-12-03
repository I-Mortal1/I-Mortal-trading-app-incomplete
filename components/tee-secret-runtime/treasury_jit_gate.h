#ifndef IMORTAL_TREASURY_JIT_GATE_H
#define IMORTAL_TREASURY_JIT_GATE_H
/* I_Mortal migration denial, NOT native capability issuance or acceptance.
 * No flags, public references, caller JSON or compile-time opt-in enable it.
 * Replace only after independent measured-runtime and all-platform acceptance. */
static inline int imortal_treasury_jit_signing_admission(void) {
    return -1;
}
#endif
