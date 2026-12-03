#ifndef IMORTAL_CONTROL_CONFIG_MEASUREMENT_H
#define IMORTAL_CONTROL_CONFIG_MEASUREMENT_H
#include <stdint.h>
/* Trusted native pre-guard collector only. Fixed inherited FD9, exact public
 * IMCF0001 configuration (2416 bytes), fully sealed anonymous object owned by
 * this nonroot UID. No caller path/FD, reads of keys/env, or file mutation.
 * Raw SHA256 matches the existing config contract. Does not decode/approve
 * configuration, prove its publisher, or independently authorize admission.
 * Leaves borrowed descriptor/offset unchanged; zero output on denial.
 * External guardian must bound execution. Not exposed to app/model harnesses. */
int imortal_control_config_measure(unsigned char [32]);
#endif
