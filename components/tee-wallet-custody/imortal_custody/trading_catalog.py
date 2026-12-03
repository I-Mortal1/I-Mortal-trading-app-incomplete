"""I_Mortal public operation names only; no execution or authorization."""
PLATFORM_DEX_BINDING = 'platform.dex.binding'
VENUES=frozenset({'robinhood','binance','coinbase','bybit','bitget','kraken','lbank','okx','kucoin','uniswap','pancakeswap','aerodrome','curve','jupiter','raydium','hyperliquid'})
OPERATIONS={'exchange.probe':'exchange.read','exchange.permissions':'exchange.read',
 'exchange.status':'exchange.read','exchange.order':'exchange.order','exchange.cancel':'exchange.order',
 'wallet.prepare-swap':'exchange.read','wallet.swap':'wallet.sign','wallet.send':'wallet.sign',
 'wallet.provision':'wallet.provision','wallet.receive':'wallet.address',PLATFORM_DEX_BINDING:'exchange.read'}
