"""I_Mortal public execution scope fields; no signer, provider or authority."""
MANUAL_ACTIONS=frozenset(('swap','sell','send','buy'))
AUTH_FIELDS=frozenset(('account_ref','role','action','policy_digest','key_fingerprint','key_version',
    'signing_digest','grant_ref','wallet_ref','network_ref','inspection_receipt_digest','request_ref'))
