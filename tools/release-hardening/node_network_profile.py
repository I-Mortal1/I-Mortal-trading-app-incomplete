"""I_Mortal fixed public diagnostic configuration; not production trust."""
CONFIGS = {
    'etc/hosts': b'127.0.0.1 localhost\n::1 localhost\n',
    'etc/nsswitch.conf': b'hosts: files dns\n',
    'etc/resolv.conf': b'nameserver 127.0.0.1\noptions timeout:1 attempts:1\n',
    'etc/imortal/openssl.cnf': b'openssl_conf = imortal_init\n[imortal_init]\nproviders = imortal_providers\nssl_conf = imortal_tls\n[imortal_providers]\ndefault = imortal_default\n[imortal_default]\nactivate = 1\n[imortal_tls]\nsystem_default = imortal_defaults\n[imortal_defaults]\nMinProtocol = TLSv1.2\n',
}


def validate_configs(configs):
    if type(configs) is not dict or configs != CONFIGS:
        raise ValueError('EXACT_DIAGNOSTIC_NETWORK_CONFIG_REQUIRED')
    return True
