#ifndef IMORTAL_PROVIDER_HOST_V1_H
#define IMORTAL_PROVIDER_HOST_V1_H
#include "admission_capsule_python_v1.h"
typedef int (*imortal_provider_pin_authorize_v1)(struct imortal_admission_capsule_pin_v1,void *,struct imortal_admission_capsule_pin_v1 *);
typedef PyObject *(*imortal_provider_receiver_factory_v1)(struct imortal_admission_capsule_pin_v1,void *);
struct imortal_provider_host_config_v1 {
 struct imortal_admission_listener_pin_v1 listener;
 imortal_admission_listener_current_v1 listener_current;
 imortal_admission_handoff_current_v1 handoff_current;
 imortal_provider_pin_authorize_v1 authorize_pin;
 imortal_provider_receiver_factory_v1 receiver_factory;
 void *context;
 PyTypeObject *receiver_type,*method_type;
 PyObject *serve_method;
};
/* I_Mortal TRUSTED NATIVE HOST ONLY, not app/model/FFI. Caller configuration and
 * owned Python references must already be independently admitted/stable. The
 * exact receiver/method/type identities come from the measured compiled module,
 * never names or caller claims. Native ports are enrolled compiled services,
 * never Python callbacks or production always-approve implementations.
 * authorize_pin must obtain independent approval of observed file identity and
 * public bytes, not echo/self-enroll them. Factory must use separately enrolled
 * protected TLS context/currentness; no key loader is provided here.
 * Sole attempt. Returns 0 before mapping (borrowed listener unchanged), or 1
 * after one response-write completion. Every failure after mapping exits 126.
 * Caller MUST retire the dedicated worker on every outcome; an external
 * supervisor must interrupt stalled ports/factories. This is a linker component,
 * NOT an executable, deployed launcher, runtime approval or signing authority.
 */
int imortal_provider_host_once_v1(const struct imortal_provider_host_config_v1 *);
/* I_Mortal v2 production-candidate factory gate; v1 layout/ABI unchanged.
 * Public independently enrolled references only, never key material or labels
 * sufficient for authorization. Purpose1 is provider-enrollment TLS server only.
 */
struct imortal_provider_factory_binding_v2 {
 uint32_t purpose;
 uint8_t factory[32],key_version[32],server_spki[32],certificate[32],enrollment[32];
};
enum imortal_provider_factory_phase_v2 {IMORTAL_FACTORY_PRE_ADMISSION=1,IMORTAL_FACTORY_BEFORE_CREATE=2,IMORTAL_FACTORY_BEFORE_RESPONSE=3,IMORTAL_FACTORY_AFTER_RESPONSE=4};
typedef int (*imortal_provider_factory_current_v2)(struct imortal_provider_factory_binding_v2,struct imortal_admission_capsule_pin_v1,imortal_provider_receiver_factory_v1,PyObject *,unsigned,void *);
struct imortal_provider_host_config_v2 {
 struct imortal_provider_host_config_v1 host;
 struct imortal_provider_factory_binding_v2 factory_binding;
 imortal_provider_factory_current_v2 factory_current;
 void *factory_context;
};
/* Mandatory independent native admission must authenticate actual factory code,
 * immutable hardware key version/purpose/non-exportability, measured provider,
 * live revocation and actual receiver/context association, not compare labels.
 * No accepting implementation, proof service or key loader is supplied.
 * Checks before map, before factory, before/after response; exact1 only.
 * After-response denial exits126 but a public receipt may already be delivered:
 * reconcile uncertainty, never retry/refund or treat transport as signing.
 * Shares one-attempt latch with v1; v1 remains diagnostic/compatibility only.
 */
int imortal_provider_host_once_v2(const struct imortal_provider_host_config_v2 *);
#endif
