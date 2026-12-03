"""I_Mortal fixed-scope guest credential-location METADATA probe, never a harness tool.
No credential contents, environment, account names, shell, subprocess or network.
CLI is Linux-only and accepts no arguments. A reviewed existing operator channel
must deliver it; this module never creates SSH keys/access or installs itself.
"""
import json,os,re,stat,sys
from pathlib import Path
PROFILES=('gcloud','imortal-gcloud')
FILES=('credentials.db','access_tokens.db','application_default_credentials.json')
def _status(root,parts):
 path=root
 try:
  for i,part in enumerate(('',*parts)):
   if part:path=path/part
   info=path.lstat()
   if stat.S_ISLNK(info.st_mode):return 'unknown'
   if i==len(parts):return 'present'if stat.S_ISREG(info.st_mode)else'unknown'
   if not stat.S_ISDIR(info.st_mode):return 'unknown'
 except FileNotFoundError:return 'absent'
 except OSError:return 'unknown'
 return 'unknown'
def _scan(root):
 root=Path(root);homes=[('root',)];coverage_unknown=False;capped=False
 home=root/'home'
 try:
  info=home.lstat()
  if not stat.S_ISDIR(info.st_mode)or stat.S_ISLNK(info.st_mode):coverage_unknown=True
  else:
   with os.scandir(home)as entries:
    for index,entry in enumerate(entries):
     if index>=64:capped=True;coverage_unknown=True;break
     if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}',entry.name):coverage_unknown=True;continue
     homes.append(('home',entry.name))
 except FileNotFoundError:pass
 except OSError:coverage_unknown=True
 counts={profile:{'present':0,'absent':0,'unknown':0}for profile in PROFILES}
 for home in homes:
  for profile in PROFILES:
   for filename in FILES:counts[profile][_status(root,(*home,'.config',profile,filename))]+=1
 unknown=sum(row['unknown']for row in counts.values())
 return dict(title='I_Mortal guest credential-location metadata observation',scope='bounded-known-locations-not-personal-login-proof',profiles=counts,home_candidates_considered=len(homes),home_scan_capped=capped,home_coverage_unknown=coverage_unknown,known_cache_indicator_present=any(row['present']for row in counts.values()),inaccessible_or_ambiguous_locations=unknown,nonstandard_homes_and_config_paths_inspected=False,credential_contents_read=False,environment_read=False,account_names_returned=False,guest_credential_absence_verified=False,personal_account_login_verified=False,mfa_verified=False,independent_operator_control_accepted=False,production_ready=False,live_signing_enabled=False)
if __name__=='__main__':
 if len(sys.argv)!=1 or not sys.platform.startswith('linux'):raise SystemExit('FIXED_LINUX_GUEST_SCOPE_REQUIRED')
 print(json.dumps(_scan(Path('/'))))
