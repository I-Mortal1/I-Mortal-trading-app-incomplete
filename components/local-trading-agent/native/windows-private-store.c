// Trusted storage broker primitive, never a model/browser capability.
// Read security metadata only. Never repair an existing object's permissions.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <node_api.h>
#include <stdlib.h>
#include <wchar.h>

typedef struct { HANDLE handle; } lease_t;
static const napi_type_tag lease_tag = {0x81951ba473ffac28ULL,0xc3a21e975147d18bULL};
static void finish(napi_env env,void *data,void *hint) {
  (void)env; (void)hint;
  lease_t *lease=(lease_t*)data;
  if(lease) { if(lease->handle!=INVALID_HANDLE_VALUE) CloseHandle(lease->handle); free(lease); }
}
static napi_value close_lease(napi_env env,napi_callback_info info) {
  napi_value self,result; size_t count=0; bool tagged=false; lease_t *lease=NULL;
  if(napi_get_cb_info(env,info,&count,NULL,&self,NULL)!=napi_ok ||
     napi_check_object_type_tag(env,self,&lease_tag,&tagged)!=napi_ok || !tagged ||
     napi_unwrap(env,self,(void**)&lease)!=napi_ok || !lease) {
    napi_throw_error(env,NULL,"PRIVATE_STORE_LEASE_REQUIRED"); return NULL;
  }
  if(lease->handle!=INVALID_HANDLE_VALUE) { CloseHandle(lease->handle); lease->handle=INVALID_HANDLE_VALUE; }
  napi_get_undefined(env,&result); return result;
}
static BOOL private_descriptor(HANDLE file,BOOL directory) {
  HANDLE token=NULL; DWORD needed=0; TOKEN_USER *user=NULL;
  PSID owner=NULL; PACL acl=NULL; PSECURITY_DESCRIPTOR sd=NULL; BOOL accepted=FALSE;
  BYTE system_sid[SECURITY_MAX_SID_SIZE]; DWORD system_size=sizeof(system_sid);
  if(!OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&token)) {
    if(GetLastError()!=ERROR_NO_TOKEN || !OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) goto done;
  }
  GetTokenInformation(token,TokenUser,NULL,0,&needed);
  if(!needed || needed>65536) goto done;
  user=(TOKEN_USER*)malloc(needed);
  if(!user || !GetTokenInformation(token,TokenUser,user,needed,&needed)) goto done;
  if(GetSecurityInfo(file,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
      &owner,NULL,&acl,NULL,&sd)!=ERROR_SUCCESS || !sd || !owner || !acl || !IsValidAcl(acl) ||
      !IsValidSid(owner) || !EqualSid(owner,user->User.Sid) || !acl->AceCount) goto done;
  SECURITY_DESCRIPTOR_CONTROL control=0; DWORD revision=0;
  if(!GetSecurityDescriptorControl(sd,&control,&revision) ||
     (directory && !(control&SE_DACL_PROTECTED)) ||
     !CreateWellKnownSid(WinLocalSystemSid,NULL,system_sid,&system_size)) goto done;
  BOOL user_allowed=FALSE;
  for(DWORD index=0; index<acl->AceCount; index++) {
    ACE_HEADER *header=NULL;
    if(!GetAce(acl,index,(void**)&header) || !header) goto done;
    if(header->AceType==ACCESS_DENIED_ACE_TYPE) continue;
    // Object/callback/conditional ACEs require a separately reviewed evaluator.
    if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE || header->AceSize<sizeof(ACCESS_ALLOWED_ACE)) goto done;
    ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE*)header; PSID sid=(PSID)&ace->SidStart;
    if((BYTE*)sid+8>(BYTE*)header+header->AceSize ||
       (BYTE*)sid+8+((SID*)sid)->SubAuthorityCount*4>(BYTE*)header+header->AceSize || !IsValidSid(sid)) goto done;
    if(ace->Mask && !EqualSid(sid,user->User.Sid) && !EqualSid(sid,system_sid)) goto done;
    if(ace->Mask && EqualSid(sid,user->User.Sid) && !(header->AceFlags&INHERIT_ONLY_ACE)) user_allowed=TRUE;
  }
  accepted=user_allowed;
done:
  if(sd) LocalFree(sd); if(user) free(user); if(token) CloseHandle(token); return accepted;
}
static napi_value open_lease(napi_env env,napi_callback_info info) {
  napi_value args[2],result; size_t count=2,length=0; napi_valuetype type; bool directory=false;
  WCHAR *path=NULL; HANDLE file=INVALID_HANDLE_VALUE; lease_t *lease=NULL; BY_HANDLE_FILE_INFORMATION meta;
  if(napi_get_cb_info(env,info,&count,args,NULL,NULL)!=napi_ok || count!=2 ||
     napi_typeof(env,args[0],&type)!=napi_ok || type!=napi_string ||
     napi_get_value_bool(env,args[1],&directory)!=napi_ok ||
     napi_get_value_string_utf16(env,args[0],NULL,0,&length)!=napi_ok || length<4 || length>32760) goto deny;
  path=(WCHAR*)calloc(length+1,sizeof(WCHAR)); if(!path) goto deny;
  if(napi_get_value_string_utf16(env,args[0],(char16_t*)path,length+1,&length)!=napi_ok || wcslen(path)!=length ||
     !((path[0]>=L'A' && path[0]<=L'Z') || (path[0]>=L'a' && path[0]<=L'z')) || path[1]!=L':' || path[2]!=L'\\' ||
     wcschr(path+2,L':') || wcschr(path,L'/')) goto deny;
  WCHAR drive[4]={path[0],L':',L'\\',0};
  if(GetDriveTypeW(drive)!=DRIVE_FIXED) goto deny;
  // A missing FILE_SHARE_DELETE pins the opened object against replacement for
  // the lifetime of SQLite, rather than trusting only a path-before-open check.
  // FILE_READ_DATA (FILE_LIST_DIRECTORY for directories) engages Windows sharing
  // checks; metadata-only access does not establish a delete/rename lease.
  // No contents are read or returned by this broker operation.
  file=CreateFileW(path,READ_CONTROL|FILE_READ_ATTRIBUTES|FILE_READ_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,
      OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,NULL);
  if(file==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file,&meta) ||
     (meta.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) ||
     (!!(meta.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=directory) ||
     (!directory && meta.nNumberOfLinks!=1) || !private_descriptor(file,directory)) goto deny;
  DWORD flags=0;
  if(!GetVolumeInformationByHandleW(file,NULL,0,NULL,NULL,&flags,NULL,0) || !(flags&FILE_PERSISTENT_ACLS)) goto deny;
  // Match the opened object to the canonical caller path; reject short-name,
  // junction and ancestor-reparse aliases without disclosing the resolved path.
  WCHAR final_path[32768]; DWORD final_length=GetFinalPathNameByHandleW(file,final_path,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
  if(final_length<5 || final_length>=32768 || wcsncmp(final_path,L"\\\\?\\",4) || _wcsicmp(final_path+4,path)) goto deny;
  lease=(lease_t*)calloc(1,sizeof(lease_t)); if(!lease) goto deny;
  lease->handle=file; file=INVALID_HANDLE_VALUE;
  if(napi_create_object(env,&result)!=napi_ok || napi_type_tag_object(env,result,&lease_tag)!=napi_ok ||
     napi_wrap(env,result,lease,finish,NULL,NULL)!=napi_ok) goto deny;
  napi_property_descriptor method={"close",NULL,close_lease,NULL,NULL,NULL,napi_default,NULL};
  if(napi_define_properties(env,result,1,&method)!=napi_ok) {free(path); return NULL;}
  free(path); return result;
deny:
  if(file!=INVALID_HANDLE_VALUE) CloseHandle(file); if(lease) finish(env,lease,NULL); if(path) free(path);
  napi_throw_error(env,NULL,"PRIVATE_STORE_WINDOWS_ACL_REQUIRED"); return NULL;
}
NAPI_MODULE_INIT() {
  napi_property_descriptor method={"lease",NULL,open_lease,NULL,NULL,NULL,napi_default,NULL};
  if(napi_define_properties(env,exports,1,&method)!=napi_ok) return NULL;
  return exports;
}
