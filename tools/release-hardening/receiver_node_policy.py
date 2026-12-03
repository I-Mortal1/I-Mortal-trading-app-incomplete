"""Offline fixed Linux receiver launch policy; not a launcher or authority.
Never expose to model/app harnesses. Inherited environment, FDs, kernel/cgroup,
network and current TEE admission must be controlled independently.
"""
OPTIONS=(
 '--jitless','--disallow-code-generation-from-strings','--disable-proto=throw',
 '--no-addons','--no-global-search-paths','--disable-sigusr1',
 '--report-exclude-env','--report-exclude-network','--zero-fill-buffers',
 '--permission','--allow-fs-read=/opt/imortal-receiver','--allow-fs-read=/state',
 '--allow-fs-write=/state','--allow-fs-read=/etc/imortal',
 '--use-openssl-ca','--openssl-shared-config','--openssl-config=/etc/imortal/openssl.cnf',
)
def validate_options(options):
 if type(options) is not list or options!=list(OPTIONS):
  raise ValueError('EXACT_RECEIVER_NODE_OPTIONS_REQUIRED')
 return tuple(options)
def review():
 return dict(scope='fixed-linux-node-receiver-launch-policy-review-only',options=list(OPTIONS),
  executable='/usr/bin/node',entrypoint=None,installed=False,native_factory_accepted=False,
  inherited_environment_accepted=False,fd_inventory_accepted=False,os_containment_accepted=False,
  network_egress_accepted=False,all_five_platforms_accepted=False,production_ready=False,live_signing_enabled=False)
