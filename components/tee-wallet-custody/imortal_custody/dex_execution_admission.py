"""I_Mortal source-backed exchange action admission, never production authority.

Binding lookup is not quotes, simulation, signing, swaps, settlement or custody.
No flag/callback may promote an unimplemented protected DEX execution handler.
Changes require source review and independently accepted measured release policy.
"""
from .common import CustodyDenied
from .trading_catalog import VENUES,OPERATIONS
from types import MappingProxyType

DEX_VENUES=frozenset({'uniswap','pancakeswap','aerodrome','curve','jupiter','raydium','hyperliquid'})
BINDING_VENUES=frozenset({'uniswap','pancakeswap','aerodrome','curve'})
BINDING_ACTION='platform.dex.binding'
_CEX_READ_ACTIONS = frozenset({'exchange.probe', 'exchange.permissions'})
_CEX_SOURCE_ACTIONS = MappingProxyType({
    'binance': _CEX_READ_ACTIONS,
    'bybit': _CEX_READ_ACTIONS,
    'coinbase': _CEX_READ_ACTIONS,
    'kraken': _CEX_READ_ACTIONS | {'exchange.order', 'exchange.cancel', 'exchange.status'},
    'kucoin': _CEX_READ_ACTIONS,
    'lbank': _CEX_READ_ACTIONS,
})

def require_supported_dex_actions(enabled_actions):
    if type(enabled_actions) is not dict or any(type(venue) is not str for venue in enabled_actions):
        raise CustodyDenied('SNP_RUNTIME_COMPOSITION_REQUIRED')
    for venue,actions in enabled_actions.items():
        if venue not in DEX_VENUES:continue  # The runtime snapshot checks CEX coverage separately.
        allowed=frozenset({BINDING_ACTION}) if venue in BINDING_VENUES else frozenset()
        if type(actions) is not frozenset or not actions or any(type(action) is not str for action in actions) or not actions<=allowed:
            raise CustodyDenied('SNP_RUNTIME_COMPOSITION_REQUIRED')

def snapshot_enabled_actions(value):
    try:
        if type(value) is not dict:
            raise ValueError()
        result = value.copy()
        require_supported_dex_actions(result)
        if not result or not set(result) <= VENUES:
            raise ValueError()
        for venue, actions in result.items():
            if (type(actions) is not frozenset or not actions
                    or any(type(action) is not str for action in actions) or not actions<=set(OPERATIONS)):
                raise ValueError()
            if venue not in DEX_VENUES and not actions <= _CEX_SOURCE_ACTIONS.get(venue, frozenset()):
                raise ValueError()
        return MappingProxyType(result)
    except Exception:raise CustodyDenied('SNP_RUNTIME_COMPOSITION_REQUIRED') from None
