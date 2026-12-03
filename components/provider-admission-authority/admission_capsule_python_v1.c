#include "admission_capsule_python_v1.h"
#include <stdatomic.h>
#if PY_MAJOR_VERSION != 3 || PY_MINOR_VERSION != 12
#error I_Mortal_reviewed_CPython_312_required
#endif
static atomic_uint attempted;
PyObject *imortal_admission_capsule_python_once_v1(const struct imortal_admission_capsule_pin_v1 *pin,imortal_admission_handoff_current_v1 current,void *context){
 int used=atomic_exchange_explicit(&attempted,1,memory_order_relaxed);
 if(!Py_IsInitialized()||!PyGILState_Check())return NULL;
 if(used||!pin||!current||PyErr_Occurred()||PyInterpreterState_GetID(PyThreadState_GetInterpreter(PyThreadState_Get()))!=0){
  PyErr_SetString(PyExc_ValueError,"PROVIDER_CAPSULE_BRIDGE_DENIED");return NULL;
 }
 /* Allocate before checking the original budget; no allocation, import or
  * Python callback follows successful native validation. */
 PyObject *result=PyBytes_FromStringAndSize(NULL,192);
 if(!result){PyErr_Clear();PyErr_SetString(PyExc_ValueError,"PROVIDER_CAPSULE_BRIDGE_DENIED");return NULL;}
 if(!imortal_admission_read_capsule_once_v1(pin,current,context,(struct imortal_admission_capsule_v1 *)PyBytes_AS_STRING(result))||PyErr_Occurred()){
  Py_DECREF(result);PyErr_SetString(PyExc_ValueError,"PROVIDER_CAPSULE_BRIDGE_DENIED");return NULL;
 }
 return result;
}
