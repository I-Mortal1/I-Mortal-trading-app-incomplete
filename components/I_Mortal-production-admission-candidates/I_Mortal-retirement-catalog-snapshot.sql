-- I_Mortal UNSELECTED schema-local catalog snapshot, no account/key rows.
-- Run only on independently admitted TLS connection after identity/ACL check.
SELECT pg_catalog.jsonb_build_object(
 'protocol','I_Mortal-retirement-sql-catalog-v1',
 'database',pg_catalog.current_database(),
 'session_role',session_user,'current_role',current_user,
 'server_version',pg_catalog.current_setting('server_version_num'),
 'database_acl',(SELECT d.datacl::text FROM pg_catalog.pg_database d WHERE d.datname=current_database()),
 'schema',(SELECT pg_catalog.jsonb_build_array(n.nspname,n.nspowner::regrole::text,n.nspacl::text)
   FROM pg_catalog.pg_namespace n WHERE n.nspname='i_mortal_enrollment_retirement_v1'),
 'roles',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(
   u.rolname,u.rolcanlogin,u.rolinherit,u.rolsuper,u.rolbypassrls,u.rolcreaterole,u.rolcreatedb,u.rolreplication,
   (SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(parent.rolname,m.admin_option,m.inherit_option,m.set_option) ORDER BY parent.rolname),'[]'::jsonb)
    FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles parent ON parent.oid=m.roleid WHERE m.member=u.oid)) ORDER BY u.rolname),'[]'::jsonb)
   FROM pg_catalog.pg_roles u WHERE u.rolname IN(session_user,'i_mortal_retirement_runtime') OR u.oid=(SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname='i_mortal_enrollment_retirement_v1')),
 'functions',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(
   p.oid::regprocedure::text,p.proowner::regrole::text,p.proacl::text,p.prosecdef,p.proleakproof,p.provolatile,p.proparallel,
   p.proconfig,encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.pg_get_functiondef(p.oid),'UTF8')),'hex')) ORDER BY p.oid::regprocedure::text),'[]'::jsonb)
   FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='i_mortal_enrollment_retirement_v1'),
 'relations',(SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(
   c.relname,c.relkind,c.relowner::regrole::text,c.relacl::text,c.relpersistence,c.relrowsecurity,c.relforcerowsecurity,
   (SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(
    x.attname,pg_catalog.format_type(x.atttypid,x.atttypmod),x.attnotnull,x.attidentity,x.attgenerated,
    x.attcollation::regcollation::text,encode(pg_catalog.sha256(pg_catalog.convert_to(coalesce(pg_catalog.pg_get_expr(df.adbin,df.adrelid),''),'UTF8')),'hex')) ORDER BY x.attnum),'[]'::jsonb)
    FROM pg_catalog.pg_attribute x LEFT JOIN pg_catalog.pg_attrdef df ON df.adrelid=x.attrelid AND df.adnum=x.attnum WHERE x.attrelid=c.oid AND x.attnum>0 AND NOT x.attisdropped),
   (SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(k.conname,k.contype,k.convalidated,
    CASE WHEN pg_catalog.current_setting('server_version_num')::integer BETWEEN 160000 AND 179999
     THEN true ELSE (pg_catalog.to_jsonb(k)->>'conenforced')::boolean END,k.condeferrable,k.condeferred,
    encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.pg_get_constraintdef(k.oid,true),'UTF8')),'hex')) ORDER BY k.conname),'[]'::jsonb)
    FROM pg_catalog.pg_constraint k WHERE k.conrelid=c.oid),
   (SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(i.indexrelid::regclass::text,i.indisunique,i.indisvalid,i.indisready,
    encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.pg_get_indexdef(i.indexrelid),'UTF8')),'hex')) ORDER BY i.indexrelid::regclass::text),'[]'::jsonb)
    FROM pg_catalog.pg_index i WHERE i.indrelid=c.oid),
   (SELECT coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(t.tgname,t.tgenabled,
    encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.pg_get_triggerdef(t.oid,true),'UTF8')),'hex')) ORDER BY t.tgname),'[]'::jsonb)
    FROM pg_catalog.pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal),
   CASE WHEN c.relkind IN('v','m') THEN encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.pg_get_viewdef(c.oid,true),'UTF8')),'hex') ELSE NULL END)
    ORDER BY c.relname),'[]'::jsonb)
   FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='i_mortal_enrollment_retirement_v1')
);
-- One public metadata row. No raw function/constraint/default/trigger/view body
-- is returned. A catalog checksum is not database attestation or authorization.
