#!/usr/bin/env python3
"""WebKitGTK 6 host. Run with /usr/bin/python3 and a trusted absolute config path.
No HTTP listener, shell execution, certificate bypass, or software key fallback.
I_Mortal publication requires current account/device/revocation and release
acceptance in the protected backend; GUI generation checks are not that proof.
"""
import json
import math
import re
import os
import secrets
import select
import subprocess
import stat
import sys
import threading
import time
import unicodedata
import uuid
from urllib.parse import urlsplit


# Explicit transport allowlist, not signing or payment authorization.
def parse_native_json(raw, limit=262000):
    """I_Mortal strict raw boundary; never normalize duplicate authority fields."""
    if (type(limit) is not int or not 1 <= limit <= 262000
            or type(raw) not in (str, bytes) or len(raw) > limit
            or len(raw.encode('utf-8') if type(raw) is str else raw) > limit):
        raise ValueError('Invalid native JSON')
    if type(raw) is bytes:
        raw = raw.decode('utf-8', errors='strict')
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Invalid native JSON')
            result[key] = value
        return result
    def invalid(_):
        raise ValueError('Invalid native JSON')
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > 64:
            raise ValueError('Invalid native JSON')
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError('Invalid native JSON')
    return value


TRADING_METHODS = frozenset({'transaction-history','bankr-credits-history','bankr-credits-status','bankr-credits-review','bankr-credits-pay','bankr-club-checkout-prepare','bankr-club-checkout-fund','bankr-club-checkout-status','bankr-club-checkout-review','bankr-club-checkout-pay','bankr-club-checkout-cancel','bankr-club-checkout-history','bankr-club-status','bankr-club-quote','inference-account-status','inference-account-connect','inference-account-create','inference-account-disconnect','bankr-account-begin', 'bankr-account-verify', 'bankr-account-resume', 'bankr-account-status', 'bankr-account-cancel', 'bankr-chat-clear', 'chat-agent-start', 'chat-transaction-prepare', 'chat-transaction-execute', 'bankr-status', 'bankr-chat', 'agent-start', 'agent-stop', 'paper-quote', 'enroll', 'connect', 'paper-order', 'status', 'disconnect', 'revoke', 'onboard'})


TRADING_METHODS = TRADING_METHODS.union({
    'cex-link-existing', 'cex-link-status',
    'agent-stoppable-connections', 'agent-trade-performance',
})


def valid_wire_id(value):
    """I_Mortal exact UUID text shape, never normalization or authority."""
    if type(value) is not str or len(value) != 36:
        return False
    try:
        return str(uuid.UUID(value)) == value.lower()
    except ValueError:
        return False


def validate_trading_request(message):
    """I_Mortal wire shape only; native session/policy still authorize actions."""
    if (not isinstance(message, dict) or set(message) - {'channel', 'id', 'method', 'payload'}
        or message.get('channel') != 'imortal.trading.v1'
        or not isinstance(message.get('method'), str) or message['method'] not in TRADING_METHODS
        or not isinstance(message.get('id'), str)
        or ('payload' in message and not isinstance(message['payload'], dict))):
        raise ValueError('Invalid native request')
    if not valid_wire_id(message['id']):
        raise ValueError('Invalid native request')
    if not signing_values_allowed(message['method'], message.get('payload')):
        raise ValueError('Invalid native request')
    return message


def signing_values_allowed(method, payload):
    """I_Mortal signing route shape only, never transaction authorization."""
    fields = {'chat-transaction-prepare': 'intent', 'chat-transaction-execute': 'requestId',
              'agent-start': 'connectionId', 'chat-agent-start': 'selection'}
    field = fields.get(method)
    if field is None:
        return True
    if not isinstance(payload, dict) or set(payload) != {field}:
        return False
    value = payload[field]
    if field == 'selection':
        fields = {'action', 'exchangeId', 'network', 'mode', 'tradeExpiry', 'market', 'limits'}
        if (not isinstance(value, dict) or set(value) != fields
            or not all(isinstance(value[k], str) and 1 <= len(value[k].encode('utf-16-le', errors='surrogatepass')) // 2 <= 2048 for k in fields - {'limits'})
            or value['action'] != 'start' or value['mode'] not in ('paper', 'live')
            or value['tradeExpiry'] not in ('1h','2h','4h','8h','12h','1d','3d','1w','2w','1mo','2mo','3mo','6mo')
            or re.fullmatch(r'[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}/[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}', value['market']) is None
            or value['market'].split('/')[0] == value['market'].split('/')[1]
            or not isinstance(value['limits'], dict)):
            return False
        limits = value['limits']
        if 'maxInputUnits' in limits:
            return (set(limits) == {'maxInputUnits','maxTotalInputUnits','maxSlippageBps'}
                and all(isinstance(limits[k], str) and re.fullmatch(r'[1-9][0-9]{0,77}', limits[k]) is not None for k in ('maxInputUnits','maxTotalInputUnits'))
                and int(limits['maxTotalInputUnits']) >= int(limits['maxInputUnits'])
                and type(limits['maxSlippageBps']) in (int, float) and 0 <= limits['maxSlippageBps'] <= 10000 and int(limits['maxSlippageBps']) == limits['maxSlippageBps'])
        def scaled(v):
            whole, _, fraction = v.partition('.')
            return whole.zfill(24) + fraction.ljust(18, '0')
        return ({'maxNotional','maxTotalNotional'} <= set(limits) <= {'maxNotional','maxTotalNotional','maxAmount'}
            and all(isinstance(v, str) and re.fullmatch(r'(?:0|[1-9][0-9]{0,23})(?:\.[0-9]{1,18})?', v) is not None and re.search('[1-9]', v) is not None for v in limits.values())
            and scaled(limits['maxTotalNotional']) >= scaled(limits['maxNotional']))
    if field == 'intent':
        return (isinstance(value, dict) and value.get('action') in ('swap', 'sell', 'send', 'buy')
                and not set(value) - {'action', 'network', 'asset', 'amount', 'recipient', 'outputAsset', 'exchangeId'}
                and all(isinstance(item, str) and 1 <= len(item.encode('utf-16-le', errors='surrogatepass')) // 2 <= 2048 for item in value.values())
                and ('amount' not in value or re.fullmatch(r'(?:0|[1-9][0-9]{0,23})(?:\.[0-9]{1,18})?', value['amount']) is not None and re.search('[1-9]', value['amount']) is not None))
    return valid_wire_id(value)


def origin(value):
    if type(value) is not str or any(char.isspace() or ord(char) < 32 or ord(char) == 127
                                     or char == chr(92) for char in value):
        raise ValueError('HTTPS wallet origin required')
    url = urlsplit(value)
    if url.scheme != 'https' or not url.hostname or url.username is not None or url.password is not None:
        raise ValueError('HTTPS wallet origin required')
    if not re.fullmatch(r'(?:\[[0-9a-fA-F:.]+\]|[^%\[\]:]+)(?::[0-9]+)?', url.netloc):
        raise ValueError('HTTPS wallet origin required')
    port = url.port
    if port == 0:
        raise ValueError('HTTPS wallet origin required')
    host = '[' + url.hostname + ']' if ':' in url.hostname else url.hostname
    return 'https://' + host + (':' + str(port) if port not in (None, 443) else '')


# Public wire data only; no arbitrary-secret or encrypted-blob detection.
_SECRET_REPLY_FIELDS = frozenset(('privatekey','encryptedprivatekey','walletprivatekey','signingprivatekey',
    'secretkey','seed','encryptedseed','seedphrase','recoveryphrase','mnemonic','apikey','apisecret',
    'clientsecret','password','smtppassword','accesstoken','refreshtoken','credentials','privatekeypem','apitoken','authtoken','bearertoken','idtoken','sessiontoken','tradingsession','passphrase','privatekeyder','ownerprivatekey','ownerkey','signerhandle','signingkey','databaseurl','connectionstring','applicationcredentials','env','environment','environmentvariables','processenv','dotenv','googleapplicationcredentials','dkgroundpackage','encryptedkey','encryptedkeyblob','keybackup','keyblob','keyciphertext','keyfragment','keymaterial','keyshare','noncepair','partialsignature','presignature','presignaturesecret','privatekeyblob','privatekeyshare','privatescalar','sealedkey','secretfragment','secretnonce','secretshare','secretsharebytes','sharefragment','signatureshare','signingkeyshare','signingnonce','taskkeyshare','thresholdkeyshare','thresholdshare','wrappedkey','wrappedkeyblob'))
_SECRET_REPLY_SUFFIX = re.compile(r'(?:password|passphrase|passcode|otp|totp|verificationcode|recoverycode|privatekey|privatekeypem|privatekeyder|apikey|apisecret|apitoken|authtoken|bearertoken|idtoken|secret|signingkey|accesskey|accesskeyid|secretaccesskey|accesstoken|refreshtoken|sessiontoken|tradingsession|credentials|cookie|signerhandle|deviceproof|attestationproof|sessionproof|connectionstring|databaseurl|keyshare|thresholdshare|secretshare|sharefragment|keyfragment|secretfragment|privatescalar|partialsignature|signatureshare|secretnonce|signingnonce|noncepair|presignature|presignaturesecret|dkgroundpackage|policy|policies|policycontent|policycontents|policybody|policydocument|policyrules|policydecisiontrace|policyartifact|policybundle|policyfile|policysource|policyconfig|policysnapshot)$')
_PRIVATE_REPLY_PEM = re.compile(r'-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----')
_TRADING_SESSION_TEXT = re.compile(r'trade_[a-f0-9]{64}', re.IGNORECASE)

def require_public_reply(value):
    pending = [(value, 0)]; nodes = 0; text_bytes = 0
    while pending:
        item, depth = pending.pop(); nodes += 1
        if nodes > 20000 or depth > 32: raise ValueError('NATIVE_PUBLIC_REPLY_REQUIRED')
        if type(item) is str:
            text_bytes += len(item.encode('utf-8'))
            if _PRIVATE_REPLY_PEM.search(item) or _TRADING_SESSION_TEXT.search(item): raise ValueError('NATIVE_PUBLIC_REPLY_REQUIRED')
        elif type(item) is dict:
            for key, child in item.items():
                if type(key) is not str:
                    raise ValueError('NATIVE_PUBLIC_REPLY_REQUIRED')
                normalized = re.sub('[^a-z0-9]', '', unicodedata.normalize('NFKC', key).lower())
                if normalized in _SECRET_REPLY_FIELDS or _SECRET_REPLY_SUFFIX.search(normalized):
                    raise ValueError('NATIVE_PUBLIC_REPLY_REQUIRED')
                text_bytes += len(key.encode('utf-8')); pending.append((child, depth + 1))
        elif type(item) is list:
            if len(item) > 20000: raise ValueError('NATIVE_PUBLIC_REPLY_REQUIRED')
            pending.extend((child, depth + 1) for child in item)
        elif item is None or type(item) is bool: pass
        elif type(item) in (int, float):
            if not math.isfinite(item): raise ValueError('NATIVE_PUBLIC_REPLY_REQUIRED')
        else: raise ValueError('NATIVE_PUBLIC_REPLY_REQUIRED')
        if text_bytes > 262000: raise ValueError('NATIVE_PUBLIC_REPLY_REQUIRED')


# I_Mortal public error catalog BEGIN
_TRADING_PUBLIC_ERROR_CODES = frozenset([
    "ACCOUNT_CONTEXT_CHANGED",
    "AGENT_RUNTIME_NOT_CONFIGURED",
    "AGENT_SESSION_BIOMETRIC_REQUIRED",
    "AGENT_START_UNCONFIRMED",
    "AUTHENTICATED_NATIVE_SESSION_REQUIRED",
    "BANKR_ACCOUNT_CONSENT_REQUIRED",
    "BANKR_ACCOUNT_FLOW_EXPIRED",
    "BANKR_ACCOUNT_RATE_LIMITED",
    "BANKR_ACCOUNT_RECONCILIATION_REQUIRED",
    "BANKR_ACCOUNT_UNAVAILABLE",
    "BANKR_ACCOUNT_UNCERTAIN",
    "BANKR_CLUB_ALREADY_MEMBER",
    "BANKR_CLUB_CHAIN_UNAVAILABLE",
    "BANKR_CLUB_CHECKOUT_ACTIVE",
    "BANKR_CLUB_CHECKOUT_NOT_FOUND",
    "BANKR_CLUB_CONSENT_REQUIRED",
    "BANKR_CLUB_EMBEDDED_BALANCE_PRESENT",
    "BANKR_CLUB_FUNDING_REQUIRED",
    "BANKR_CLUB_FUNDING_UNVERIFIED",
    "BANKR_CLUB_INVALID_REQUEST",
    "BANKR_CLUB_PAYMENT_UNCERTAIN",
    "BANKR_CLUB_PRICE_INCREASED",
    "BANKR_CLUB_REVIEW_EXPIRED",
    "BANKR_CLUB_UNAVAILABLE",
    "BANKR_CLUB_UNVERIFIED_QUOTE",
    "BANKR_CONFIGURATION_REQUIRED",
    "BANKR_CREDITS_REQUIRED",
    "BANKR_CREDITS_UNAVAILABLE",
    "BANKR_CREDIT_CONSENT_REQUIRED",
    "BANKR_CREDIT_INVALID_REQUEST",
    "BANKR_CREDIT_REVIEW_EXPIRED",
    "BANKR_CREDIT_TOPUP_ACTIVE",
    "BANKR_CREDIT_TOPUP_NOT_CONFIGURED",
    "BANKR_CREDIT_TOPUP_REJECTED",
    "BANKR_CREDIT_TOPUP_UNCERTAIN",
    "BANKR_EMAIL_VERIFICATION_FAILED",
    "BANKR_MFA_REQUIRED",
    "BANKR_UNAVAILABLE",
    "CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED",
    "CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED",
    "CEX_BROKER_OUTCOME_UNCERTAIN",
    "CEX_BROKER_PROGRAM_NOT_VERIFIED",
    "CEX_BROKER_RECONCILIATION_UNAVAILABLE",
    "CHAT_APPROVAL_CONSUMED",
    "CHAT_APPROVAL_EXPIRED",
    "CHAT_BIOMETRIC_REQUIRED",
    "CHAT_CONNECTIONS_REQUIRED",
    "CHAT_DATA_UNAVAILABLE",
    "CHAT_MESSAGE_INVALID",
    "CHAT_ONE_ACTION_AT_A_TIME",
    "CHAT_PLAN_INVALID",
    "CHAT_SECRET_REJECTED",
    "CHAT_TRANSACTION_NOT_CONFIGURED",
    "CHAT_TRANSACTION_UNCERTAIN",
    "CURRENT_REGISTRATION_CONSENT_AND_FEE_GRANT_REQUIRED",
    "DELEGATED_EXECUTION_NOT_CONFIGURED",
    "DELEGATED_SIGNER_MISMATCH",
    "DEVICE_ENROLLMENT_REQUIRED",
    "EVM_DEVICE_WALLET_BINDING_REQUIRED",
    "EXCHANGE_AUTHENTICATION_FAILED",
    "EXCHANGE_CONNECTION_FAILED",
    "EXCHANGE_NETWORK_UNAVAILABLE",
    "EXCHANGE_RATE_LIMITED",
    "FEE_CREDIT_REQUIRED",
    "FEE_ORDER_BINDING_UNCERTAIN",
    "FEE_RECONCILIATION_UNAVAILABLE",
    "FEE_RESERVATION_NOT_CURRENT",
    "FEE_SERVICE_OUTCOME_UNCERTAIN",
    "HYPERLIQUID_BUILDER_FEE_POLICY_REQUIRED",
    "INDEPENDENT_APPROVAL_KEY_REQUIRED",
    "INFERENCE_ACCOUNT_APPROVAL_CANCELLED",
    "INFERENCE_ACCOUNT_AUTHENTICATION_FAILED",
    "INFERENCE_ACCOUNT_BUSY",
    "INFERENCE_ACCOUNT_CHALLENGE_INVALID",
    "INFERENCE_ACCOUNT_CONSENT_REQUIRED",
    "INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED",
    "INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED",
    "INFERENCE_ACCOUNT_SIGNER_REQUIRED",
    "INFERENCE_ACCOUNT_UNAVAILABLE",
    "INVALID_OAUTH_CALLBACK",
    "INVALID_OAUTH_STATE",
    "INVALID_PAPER_WORKSPACE",
    "INVALID_PUBLIC_MARKET",
    "INVALID_TRADE_EXPIRY",
    "INVALID_TRADING_GRANT",
    "KRAKEN_CLI_COMMAND_FAILED_NO_AUTOMATIC_RETRY",
    "KRAKEN_CLI_PAPER_MODE_NOT_CONFIRMED",
    "LIVE_EXECUTION_DISABLED",
    "MISSING_API_PASSPHRASE",
    "MISSING_LOCAL_EXCHANGE_CREDENTIALS",
    "NATIVE_CREDENTIAL_SETUP_REQUIRED",
    "NATIVE_DEX_DRIVER_NOT_CONFIGURED",
    "NATIVE_HOST_INTEGRATION_REQUIRED",
    "NATIVE_PREPARED_SWAP_EXECUTOR_REQUIRED",
    "NATIVE_PUBLIC_REPLY_REQUIRED",
    "OAUTH_APP_CONFIGURATION_REQUIRED",
    "OAUTH_AUTHORIZATION_CANCELLED",
    "OAUTH_SCOPE_VERIFICATION_REQUIRED",
    "OAUTH_TOKEN_EXCHANGE_FAILED",
    "OAUTH_TOKEN_EXPIRED",
    "OFFICIAL_CLI_PUBLIC_DATA_UNAVAILABLE",
    "ONBOARDING_ALREADY_ACTIVE",
    "ONECLAW_USER_AUTHORIZATION_REQUIRED",
    "ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED",
    "OWNER_DEVICE_AUTHORIZATION_REQUIRED",
    "OWNER_DEVICE_CONFIRMATION_REQUIRED",
    "OWNER_KEY_USE_FORBIDDEN",
    "PREPARED_SWAP_BUNDLE_REQUIRED",
    "PROTECTED_BASE_USDC_RESERVATION_REQUIRED",
    "PROTECTED_CEX_BROKER_SERVICES_REQUIRED",
    "PROTECTED_DEX_DELEGATION_REQUIRED",
    "PROTECTED_EXCHANGE_SIGNER_REQUIRED",
    "PROTECTED_JUPITER_EXECUTOR_REQUIRED",
    "PROTECTED_PLATFORM_FEE_SERVICES_REQUIRED",
    "PUBLIC_MARKET_PROVIDER_REQUIRED",
    "RAYDIUM_TOKEN_ACCOUNT_REQUIRED",
    "ROBINHOOD_TEE_REQUEST_REJECTED",
    "ROBINHOOD_TEE_SIGNATURE_REJECTED",
    "SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED",
    "SIGNING_ROUTE_REQUIRED",
    "SOLANA_USER_FEE_PAYER_REQUIRED",
    "STALE_PUBLIC_TICKER",
    "SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED",
    "TEE_PROTECTED_EXECUTION_REQUIRED",
    "TEE_PROTECTED_EGRESS_REQUIRED",
    "TEE_PROTECTED_EXECUTION_UNCERTAIN",
    "TEE_PROTECTED_INFERENCE_REQUIRED",
    "TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED",
    "TRADING_AUTHORIZATION_REQUIRED",
    "TRADING_GRANT_EXPIRED",
    "TRADING_GRANT_REVOKED",
    "TRADING_MODE_MISMATCH",
    "TRADING_PAIR_UNVERIFIED",
    "TRADING_STOPPED",
    "TRUSTED_CURRENT_TIME_REQUIRED",
    "UNSUPPORTED_PUBLIC_MARKET",
    "UNVERIFIED_DEX_CONFIGURATION",
    "UNVERIFIED_KRAKEN_CLI_BINARY",
    "UNVERIFIED_OFFICIAL_CLI",
    "UNVERIFIED_PUBLIC_TICKER",
    "VERIFIED_EVM_WALLET_DRIVER_REQUIRED",
    "VERIFIED_REGISTERED_DEVICE_REQUIRED",
    "VERIFIED_SOLANA_DRIVER_REQUIRED",
])
# I_Mortal public error catalog END


def allows_trading_result(method, result):
    """I_Mortal scoped readiness/status shapes; no authority or freshness proof."""
    if method not in ('enroll', 'status'):
        return True
    def text(value, maximum):
        return isinstance(value, str) and 1 <= len(value.encode('utf-16-le', errors='surrogatepass')) // 2 <= maximum
    def timestamp(value):
        return type(value) in (int, float) and 0 < value <= 9007199254740991 and value == int(value)
    def known(value, required, optional=()):
        return isinstance(value, dict) and set(required) <= set(value) and not set(value) - set(required) - set(optional)
    if method == 'enroll':
        return (known(result, ('ownerDeviceId','deviceAuthenticated','paperReady','liveEnrollmentReady','liveAuthorized','expiresAt'))
                and text(result['ownerDeviceId'], 256) and re.fullmatch('[A-Za-z0-9_.:@+-]+', result['ownerDeviceId']) is not None
                and all(type(result[key]) is bool for key in ('deviceAuthenticated','paperReady','liveEnrollmentReady'))
                and result['liveAuthorized'] is False and timestamp(result['expiresAt']))
    if not isinstance(result, list) or len(result) > 100:
        return False
    for row in result:
        if not isinstance(row, dict):
            return False
        agent = 'tradingAuthorized' in row or 'appLoginAllowed' in row
        if agent:
            if not known(row, ('connectionId','exchangeId','mode','expiresAt','connected','tradingAuthorized','appLoginAllowed')) or row['tradingAuthorized'] is not True or row['appLoginAllowed'] is not False:
                return False
        elif (not known(row, ('connectionId','exchangeId','network','tradeExpiry','mode','expiresAt','connected'), ('market',))
              or not text(row['network'], 128) or row['tradeExpiry'] is not None and row['tradeExpiry'] not in ('1h','2h','4h','8h','12h','1d','3d','1w','2w','1mo','2mo','3mo','6mo')
              or 'market' in row and not text(row['market'], 161)):
            return False
        if (not valid_wire_id(row['connectionId']) or not text(row['exchangeId'], 40) or row['mode'] not in ('paper', 'live')
            or not timestamp(row['expiresAt']) or type(row['connected']) is not bool or row['mode'] == 'paper' and row['connected']):
            return False
    return True


def require_reply_envelope(response, expected_id):
    """I_Mortal closed correlated reply shape, not execution confirmation."""
    if (not isinstance(response, dict) or response.get('channel') != 'imortal.trading.v1'
        or not isinstance(response.get('id'), str) or response['id'] != expected_id
        or type(response.get('ok')) is not bool):
        raise ValueError('Invalid worker reply')
    allowed = {'channel', 'id', 'ok', 'result'} if response['ok'] else {'channel', 'id', 'ok', 'error'}
    if set(response) - allowed:
        raise ValueError('Invalid worker reply')
    if not response['ok'] and (set(response) != allowed or not isinstance(response.get('error'), str)
                              or not 1 <= len(response['error']) <= 128 or re.fullmatch('[A-Z][A-Z0-9_]*', response['error']) is None
                              or response['error'] not in _TRADING_PUBLIC_ERROR_CODES):
        raise ValueError('Invalid worker reply')


def require_accepted_worker_isolation():
    # I_Mortal: no independently accepted worker sandbox is composed.
    raise ValueError('NATIVE_HOST_INTEGRATION_REQUIRED')


class Worker:
    def __init__(self, config):
        arguments = config.get('workerArguments', [])
        executable = config.get('workerExecutable')
        if executable is not None and (type(executable) is not str or chr(0) in executable
                                       or not os.path.isabs(executable)):
            raise ValueError('Absolute installed worker executable required')
        if (type(arguments) is not list
                or any(type(argument) is not str or chr(0) in argument for argument in arguments)
                or (arguments and executable is None)):
            raise ValueError('Worker arguments require a configured executable and plain text')
        self.executable = executable
        self.arguments = tuple(arguments)
        self.process = None
        self.buffer = b''
        self.lifecycle = threading.Lock()
        self.requests = threading.Lock()
        self.stopped = False

    def request(self, message, source):
        if self.executable:
            require_accepted_worker_isolation()
        if not self.requests.acquire(blocking=False):
            raise ValueError('Native operation already active')
        try:
            return self._request(message, source)
        finally:
            self.requests.release()

    def _request(self, message, source):
        if self.executable:
            require_accepted_worker_isolation()
        try:
            with self.lifecycle:
                if self.stopped:
                    raise ValueError('Native worker unavailable')
                if not self.executable:
                    return dict(channel='imortal.trading.v1', id=message['id'], ok=False, error='NATIVE_HOST_INTEGRATION_REQUIRED')
                if self.process is None:
                    env = {key: os.environ[key] for key in ['HOME', 'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS'] if key in os.environ}
                    env.update(PATH='/usr/bin:/bin', LANG='C.UTF-8')
                    self.process = subprocess.Popen([self.executable, *self.arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                    stderr=subprocess.DEVNULL, env=env, shell=False, start_new_session=True)
                active = self.process
            wire = json.dumps(dict(sourceOrigin=source, message=message)).encode() + b'\n'
            deadline = time.monotonic() + 110
            self._write_request(active, wire, deadline)
            while True:
                with self.lifecycle:
                    if self.stopped:
                        raise ValueError('Native worker unavailable')
                    if b'\n' in self.buffer:
                        line, self.buffer = self.buffer.split(b'\n', 1)
                        break
                wait = deadline - time.monotonic()
                if wait <= 0 or not select.select([active.stdout], [], [], wait)[0]:
                    raise TimeoutError()
                chunk = os.read(active.stdout.fileno(), 4096)
                if not chunk:
                    raise EOFError()
                with self.lifecycle:
                    if self.stopped:
                        raise ValueError('Native worker unavailable')
                    if len(self.buffer) + len(chunk) > 262144:
                        raise ValueError('Oversized worker reply')
                    self.buffer += chunk
            response = parse_native_json(line)
            require_reply_envelope(response, message['id'])
            if response['ok'] and not allows_trading_result(message.get('method'), response.get('result')):
                raise ValueError('Invalid worker result')
            require_public_reply(response)
            with self.lifecycle:
                if self.stopped or response.get('id') != message['id'] or response.get('channel') != 'imortal.trading.v1':
                    raise ValueError('Invalid worker reply')
            return response
        except Exception:
            self.close()
            raise ValueError('Native request denied or uncertain') from None

    def _write_request(self, active, wire, deadline):
        descriptor = active.stdin.fileno()
        os.set_blocking(descriptor, False)
        offset = 0
        while offset < len(wire):
            if self.stopped:
                raise ValueError('Native worker unavailable')
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([], [descriptor], [], remaining)[1]:
                raise TimeoutError()
            if self.stopped or time.monotonic() >= deadline:
                raise TimeoutError()
            try:
                count = os.write(descriptor, memoryview(wire)[offset:])
            except (BlockingIOError, InterruptedError):
                continue
            if not 0 < count <= len(wire) - offset:
                raise EOFError()
            offset += count
        if self.stopped or time.monotonic() >= deadline:
            raise TimeoutError()

    def close(self):
        with self.lifecycle:
            self.stopped = True
            active, self.process = self.process, None
            self.buffer = b''
        if active:
            import signal
            try:
                try:
                    os.killpg(active.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                active.wait(timeout=5)
            finally:
                try:
                    active.stdin.close()
                finally:
                    active.stdout.close()


def require_runtime_helpers():
    """Reject partial standard Linux WebKit installs before its native abort path.

    This is a dependency check, not package authenticity or sandbox attestation.
    Custom-prefix/bundled deployments require their own approved runtime image.
    """
    import sysconfig
    multiarch = sysconfig.get_config_var('MULTIARCH') or ''
    directories = ['/usr/libexec/webkitgtk-6.0', '/usr/lib/webkitgtk-6.0', '/usr/lib64/webkitgtk-6.0']
    if multiarch and all(c.isalnum() or c in '-_' for c in multiarch):
        directories.append('/usr/lib/' + multiarch + '/webkitgtk-6.0')
    executable = lambda path: os.path.isfile(path) and os.access(path, os.X_OK)
    if not any(all(executable(os.path.join(directory, name))
                   for name in ('WebKitWebProcess', 'WebKitNetworkProcess')) for directory in directories):
        raise RuntimeError('Complete standard WebKit runtime required')
    if not all(executable(path) for path in ('/usr/bin/bwrap', '/usr/bin/xdg-dbus-proxy')):
        raise RuntimeError('WebKit sandbox tools required')


def main(config):
    if (type(config) is not dict or any(type(key) is not str for key in config)
            or set(config)-{'walletUrl', 'workerArguments', 'workerExecutable'}):
        raise ValueError('Exact host configuration required')
    url = config.get('walletUrl')
    allowed = origin(url)
    if '?' in url or '#' in url:
        raise ValueError('Fixed wallet URL required')
    worker = Worker(config)
    require_runtime_helpers()
    import gi
    gi.require_version('Gtk', '4.0')
    gi.require_version('WebKit', '6.0')
    from gi.repository import Gtk, WebKit, GLib
    token = secrets.token_hex(32)
    app = Gtk.Application(application_id='com.imortal.devicehost')
    state = dict(generation=0, busy=False, closed=False)
    activated = False

    def activate(application):
        nonlocal activated
        if state['closed']:
            return
        if activated:
            window = application.get_active_window()
            if window is not None:
                window.present()
            return
        activated = True
        manager = WebKit.UserContentManager()
        view = WebKit.WebView(user_content_manager=manager)
        settings = view.get_settings()
        settings.set_enable_developer_extras(False)
        settings.set_javascript_can_open_windows_automatically(False)
        # Only the top frame receives the unguessable capability. Child frames
        # cannot claim origin simply by supplying an origin field in JSON.
        script = r'''(() => {
const token=TOKEN,pending=new Map();
const documentId=Array.from(crypto.getRandomValues(new Uint8Array(16)),byte=>byte.toString(16).padStart(2,'0')).join('');
let retired=false;
Object.defineProperty(window,'__imortalNativeReply',{value:(targetDocument,id,data)=>{
    if(targetDocument!==documentId)return;
    const request=pending.get(id);
    if(!request)return;
    pending.delete(id);
    clearTimeout(request.timer);
    request.resolve(data);
}});
Object.defineProperty(window,'imortalLinuxTrading',{value:{postMessage(message){
    const id=message.id;
    const failure=error=>({channel:'imortal.trading.v1',id,ok:false,error});
    if(retired)return Promise.resolve(failure('NATIVE_HOST_INTEGRATION_REQUIRED'));
    if(pending.size!==0)return Promise.resolve(failure('ONBOARDING_ALREADY_ACTIVE'));
    return new Promise(resolve=>{
        const timer=setTimeout(()=>{
            pending.delete(id);
            retired=true;
            resolve(failure('NATIVE_HOST_INTEGRATION_REQUIRED'));
        },115000);
        pending.set(id,{resolve,timer});
        try {
            window.webkit.messageHandlers.imortalNative.postMessage(JSON.stringify({token,documentId,message}));
        } catch {
            clearTimeout(timer);
            pending.delete(id);
            resolve(failure('NATIVE_HOST_INTEGRATION_REQUIRED'));
        }
    });
}}});
})();'''.replace('TOKEN', json.dumps(token))
        manager.add_script(WebKit.UserScript.new(script, WebKit.UserContentInjectedFrames.TOP_FRAME, WebKit.UserScriptInjectionTime.START, [allowed + '/*'], None))

        def trusted(value):
            try:
                return origin(value or '') == allowed
            except ValueError:
                return False

        def can_reply(generation):
            return not state['closed'] and generation == state['generation'] and trusted(view.get_uri())

        def publish(generation, document_id, request_id, payload):
            if not can_reply(generation):
                return
            code = ('window.__imortalNativeReply(' + json.dumps(document_id)
                    + ',' + json.dumps(request_id) + ',' + payload + ')')
            view.evaluate_javascript(code, -1, None, None, None, None, None)

        def reply(generation, document_id, message, response):
            # Only the active operation queues this callback. Retire it even
            # when its document has changed and publication must be suppressed.
            state['busy'] = False
            if not can_reply(generation):
                return False
            try:
                # Recheck at publication, after the cross-thread idle queue.
                require_public_reply(response)
                require_reply_envelope(response, message['id'])
                if response['ok'] and not allows_trading_result(message.get('method'), response.get('result')):
                    raise ValueError('Invalid worker result')
                payload = json.dumps(response, allow_nan=False)
            except (ValueError, TypeError, KeyError, OverflowError):
                worker.close()
                payload = json.dumps(dict(channel='imortal.trading.v1', id=message['id'],
                                          ok=False, error='NATIVE_HOST_INTEGRATION_REQUIRED'))
            publish(generation, document_id, message['id'], payload)
            return False

        def received(_, result):
            if state['closed']:
                return
            try:
                raw = result.to_string()
                if type(raw) is not str or len(raw) > 34000 or len(raw.encode('utf-8')) > 34000 or not trusted(view.get_uri()):
                    return
                envelope = parse_native_json(raw, 34000)
                if not isinstance(envelope, dict) or set(envelope) != {'token', 'documentId', 'message'}:
                    return
                if not secrets.compare_digest(envelope.get('token', ''), token):
                    return
                document_id = envelope['documentId']
                if type(document_id) is not str or not re.fullmatch(r'[0-9a-f]{32}', document_id):
                    return
                message = validate_trading_request(envelope['message'])
                generation = state['generation']
                failure = dict(channel='imortal.trading.v1', id=message['id'], ok=False, error='ONBOARDING_ALREADY_ACTIVE' if state['busy'] else 'NATIVE_HOST_INTEGRATION_REQUIRED')
                if state['busy']:
                    # Do not clear the in-flight operation's busy flag.
                    publish(generation, document_id, message['id'], json.dumps(failure))
                    return
                state['busy'] = True
                def run():
                    try:
                        response = worker.request(message, allowed)
                    except Exception:
                        response = failure
                    GLib.idle_add(reply, generation, document_id, message, response)
                try:
                    threading.Thread(target=run, daemon=True).start()
                except RuntimeError:
                    reply(generation, document_id, message, failure)
            except (ValueError, TypeError, KeyError):
                return

        manager.connect('script-message-received::imortalNative', received)
        manager.register_script_message_handler('imortalNative', None)
        def policy(_, decision, kind):
            if state['closed']:
                decision.ignore()
                return True
            if kind in (WebKit.PolicyDecisionType.NAVIGATION_ACTION, WebKit.PolicyDecisionType.NEW_WINDOW_ACTION):
                action = decision.get_navigation_action()
                if kind == WebKit.PolicyDecisionType.NEW_WINDOW_ACTION or not trusted(action.get_request().get_uri()):
                    state['generation'] += 1
                    if state['busy']:
                        worker.close()
                    decision.ignore()
                    return True
            return False
        def load_changed(_, event):
            if not state['closed'] and event == WebKit.LoadEvent.STARTED:
                state['generation'] += 1
                if state['busy']:
                    worker.close()
        view.connect('decide-policy', policy)
        view.connect('load-changed', load_changed)
        view.connect('load-failed-with-tls-errors', lambda *_: False)  # Default TLS failure remains enforced.
        view.get_network_session().connect('download-started', lambda _, download: download.cancel())
        window = Gtk.ApplicationWindow(application=application, title='I-Mortal', default_width=1200, default_height=850)
        window.set_child(view)
        def close(*_):
            if state['closed']:
                return False
            state['closed'] = True
            worker.close()
            return False
        window.connect('close-request', close)
        view.load_uri(url)
        window.present()
    app.connect('activate', activate)
    return app.run([])


def run_cli(arguments=None):
    """Shared entry point for the source runner and compiled extension launcher."""
    arguments = sys.argv[1:] if arguments is None else list(arguments)
    if len(arguments) != 1 or not os.path.isabs(arguments[0]):
        return 'Supply an absolute trusted host configuration path.'
    try:
        limit = 16 * 1024
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
        flags |= getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_BINARY', 0)
        named = os.lstat(arguments[0])
        if (not stat.S_ISREG(named.st_mode) or getattr(named, 'st_file_attributes', 0)&0x400
                or not 1 <= named.st_size <= limit):
            raise ValueError('Bounded host configuration required')
        descriptor = os.open(arguments[0], flags)
        try:
            info = os.fstat(descriptor)
            if ((info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns)
                    != (named.st_dev, named.st_ino, named.st_mode, named.st_size, named.st_mtime_ns)):
                raise ValueError('Host configuration changed before open')
            with os.fdopen(descriptor, 'rb', closefd=False) as file:
                raw = file.read(info.st_size + 1)
            after = os.fstat(descriptor)
            if (len(raw) != info.st_size
                    or (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    != (info.st_size, info.st_mtime_ns, info.st_ctime_ns)):
                raise ValueError('Host configuration changed during read')
            config = parse_native_json(raw, limit)
        finally:
            os.close(descriptor)
        if type(config) is not dict:
            raise ValueError('Host configuration object required')
        return main(config)
    except Exception:
        return 'Native host unavailable. Check WebKitGTK 6, GTK4, trusted HTTPS and installed configuration.'


if __name__ == '__main__':
    sys.exit(run_cli())
