#define _GNU_SOURCE
#include "provider_host_v1.h"
#include "runtime_guard.h"
#include <stdatomic.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static atomic_uint attempted;
static int method_ok(const struct imortal_provider_host_config_v1 *c){
 return c->receiver_type&&c->method_type&&c->serve_method&&
  Py_TYPE((PyObject *)c->receiver_type)==&PyType_Type&&PyType_Check((PyObject *)c->method_type)&&
  c->method_type!=&PyFunction_Type&&c->method_type!=&PyMethod_Type&&c->method_type!=&PyType_Type&&
  Py_TYPE(c->serve_method)==c->method_type&&c->method_type->tp_call&&
  c->receiver_type->tp_dict&&PyDict_CheckExact(c->receiver_type->tp_dict)&&
  PyDict_GetItemString(c->receiver_type->tp_dict,"serve_capsule")==c->serve_method;
}
static int denied(void){PyErr_SetString(PyExc_ValueError,"PROVIDER_NATIVE_HOST_DENIED");return 0;}
static int nonzero(const uint8_t value[32]){unsigned seen=0;for(unsigned i=0;i<32;i++)seen|=value[i];return seen!=0;}
static int binding_ok(struct imortal_provider_factory_binding_v2 b){return b.purpose==1&&nonzero(b.factory)&&nonzero(b.key_version)&&nonzero(b.server_spki)&&nonzero(b.certificate)&&nonzero(b.enrollment);}
static int factory_gate(const struct imortal_provider_host_config_v2 *g,const struct imortal_provider_host_config_v1 *c,struct imortal_admission_capsule_pin_v1 pin,PyObject *receiver,unsigned phase){return g->factory_current(g->factory_binding,pin,c->receiver_factory,receiver,phase,g->factory_context)==1&&!PyErr_Occurred()&&method_ok(c);}
static int host_once(const struct imortal_provider_host_config_v1 *input,const struct imortal_provider_host_config_v2 *enhanced,int v2){
 int used=atomic_exchange_explicit(&attempted,1,memory_order_relaxed);
 if(!Py_IsInitialized()||!PyGILState_Check())return 0;
 if(used||(v2?!enhanced:!input)||PyErr_Occurred()||PyInterpreterState_GetID(PyThreadState_GetInterpreter(PyThreadState_Get()))!=0)return denied();
 const struct imortal_provider_host_config_v2 g=v2?*enhanced:(struct imortal_provider_host_config_v2){0};
 const struct imortal_provider_host_config_v1 c=v2?g.host:*input;
 if(v2&&(!g.factory_current||!binding_ok(g.factory_binding)))return denied();
 if(!c.listener_current||!c.handoff_current||!c.authorize_pin||!c.receiver_factory||!method_ok(&c))return denied();
 /* Keep exact admitted identities alive across all native ports/factory calls. */
 Py_INCREF((PyObject *)c.receiver_type);Py_INCREF((PyObject *)c.method_type);Py_INCREF(c.serve_method);
 const struct imortal_admission_capsule_pin_v1 empty={0};
 if(v2&&!factory_gate(&g,&c,empty,NULL,IMORTAL_FACTORY_PRE_ADMISSION)){Py_DECREF(c.serve_method);Py_DECREF((PyObject *)c.method_type);Py_DECREF((PyObject *)c.receiver_type);return denied();}
 struct imortal_admission_capsule_v1 capsule;
 if(!imortal_admission_accept_map_once_v1(&c.listener,c.listener_current,c.handoff_current,c.context,&capsule)){
  Py_DECREF(c.serve_method);Py_DECREF((PyObject *)c.method_type);Py_DECREF((PyObject *)c.receiver_type);return denied();
 }
 /* The role transition is irreversible. No failure may return to a caller
  * holding assumptions about the former listener layout. No exception logging. */
 struct stat file;if(fstat(4,&file)||!S_ISREG(file.st_mode))_exit(126);
 struct imortal_admission_capsule_pin_v1 observed={.device=(uint64_t)file.st_dev,.inode=file.st_ino,.expected=capsule},approved={0};
 if(c.authorize_pin(observed,c.context,&approved)!=1||PyErr_Occurred()||approved.device!=observed.device||approved.inode!=observed.inode||
  memcmp(approved.expected.bytes,observed.expected.bytes,192)||!method_ok(&c))_exit(126);
 if(v2&&!factory_gate(&g,&c,approved,NULL,IMORTAL_FACTORY_BEFORE_CREATE))_exit(126);
 PyObject *packet=imortal_admission_capsule_python_once_v1(&approved,c.handoff_current,c.context);
 if(!packet||PyErr_Occurred()||!method_ok(&c))_exit(126);
 PyObject *receiver=c.receiver_factory(approved,c.context);
 if(!receiver||PyErr_Occurred()||Py_TYPE(receiver)!=c.receiver_type||!method_ok(&c))_exit(126);
 if(v2&&!factory_gate(&g,&c,approved,receiver,IMORTAL_FACTORY_BEFORE_RESPONSE))_exit(126);
 /* Frozen unbound compiled method: instance attribute shadowing is ignored. */
 PyObject *result=PyObject_CallFunctionObjArgs(c.serve_method,receiver,packet,NULL);
 if(!result||PyErr_Occurred()||result!=Py_True||!method_ok(&c))_exit(126);
 if(v2&&!factory_gate(&g,&c,approved,receiver,IMORTAL_FACTORY_AFTER_RESPONSE))_exit(126);
 Py_DECREF(result);Py_DECREF(receiver);Py_DECREF(packet);Py_DECREF(c.serve_method);
 Py_DECREF((PyObject *)c.method_type);Py_DECREF((PyObject *)c.receiver_type);
 return 1;
}

int imortal_provider_host_once_v1(const struct imortal_provider_host_config_v1 *input){return host_once(input,NULL,0);}
int imortal_provider_host_once_v2(const struct imortal_provider_host_config_v2 *input){return host_once(NULL,input,1);}
