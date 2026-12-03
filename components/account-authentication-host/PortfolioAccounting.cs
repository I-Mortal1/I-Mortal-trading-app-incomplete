using System.Text.RegularExpressions;
using System.Globalization;

// Internal receipt data only. There is deliberately no browser append endpoint.
// Trusted reconciliation must verify movements, valuations, sequencing and fees.
// This is weighted-average book accounting, not a tax report or proof of custody.
public sealed record PortfolioMovement(string Network, string AssetRef, string Symbol, decimal Quantity);
public sealed record TransactionAccounting(long Sequence, PortfolioMovement[] Movements,
    decimal? NotionalUsd, decimal? FeeUsd, decimal? TransferredCostBasisUsd = null);
public sealed record PortfolioValuation(DateTimeOffset At, decimal ValueUsd, decimal CumulativeExternalFlowUsd);
public sealed record PositionPrice(string Network, string AssetRef, decimal PriceUsd, DateTimeOffset ObservedAt);
public sealed record PortfolioPosition(string Network, string AssetRef, string Symbol, decimal? Balance,
    decimal? BalanceUsd, decimal? AverageCostUsd, decimal? EntryPriceUsd, decimal? UnrealisedUsd,
    decimal? UnrealisedPercent, decimal? RealizedUsd, decimal? RealizedPercent, decimal? TotalReturnUsd,
    decimal? TotalReturnPercent, decimal? BasisUsd, decimal? RealizedBasisUsd, string Message);
public sealed record PortfolioMetrics(decimal? UnrealisedUsd, decimal? UnrealisedPercent,
    decimal? RealizedUsd, decimal? RealizedPercent, decimal? TotalReturnUsd, decimal? TotalReturnPercent);
public sealed record AccountPerformance(PortfolioValuation[] History, PortfolioMetrics Metrics,
    decimal? PeriodPnlUsd, decimal? PeriodReturnPercent, string Message);

public static class PortfolioAccounting
{
    public static string Identity(string network, string asset)
    {
        if (network is null || asset is null) throw new ArgumentException("Exact network and asset identity required.");
        if (!Regex.IsMatch(network, "^[a-z0-9][a-z0-9_-]{0,99}$") || network is "unknown" or "all" ||
            !(asset == "native" || Regex.IsMatch(asset, "^0x[0-9a-fA-F]{40}$|^[1-9A-HJ-NP-Za-km-z]{32,44}$")) ||
            asset == "0x" + new string('0', 40)) throw new ArgumentException("Exact network and asset identity required.");
        var evm=new[]{"eth","base","arbitrum","optimism","polygon_pos","bsc","avax","linea","scroll","zksync","unichain"};
        if(evm.Contains(network) && asset!="native" && !asset.StartsWith("0x",StringComparison.Ordinal) ||
            network=="solana" && asset.StartsWith("0x",StringComparison.Ordinal) || network=="bitcoin" && asset!="native")
            throw new ArgumentException("Asset format does not match network.");
        return network + ":" + (asset.StartsWith("0x", StringComparison.Ordinal) ? asset.ToLowerInvariant() : asset);
    }
    public static void Validate(AccountTransaction receipt)
    {
        if (receipt.Accounting is not { } a) return;
        if (a.Sequence < 1 || a.Movements is not { Length: >= 1 and <= 2 } || a.NotionalUsd < 0 ||
            a.FeeUsd < 0 || a.TransferredCostBasisUsd < 0) throw new ArgumentException("Invalid receipt accounting.");
        foreach (var m in a.Movements)
        {
            Identity(m.Network, m.AssetRef);
            if (m.Quantity <= 0 || string.IsNullOrWhiteSpace(m.Symbol) || m.Symbol.Length > 40 || m.Symbol.Any(char.IsControl))
                throw new ArgumentException("Invalid asset movement.");
        }
        if (a.Movements.Select(m => Identity(m.Network, m.AssetRef)).Distinct().Count() != a.Movements.Length ||
            (receipt.Type == "swap" ? a.Movements.Length != 2 : a.Movements.Length != 1) ||
            (receipt.Type != "receive" && a.TransferredCostBasisUsd is not null) ||
            (receipt.Type is "send" or "receive" or "qr-payment" && a.NotionalUsd is not null))
            throw new ArgumentException("Accounting does not match transaction action.");
        string Number(string value){var parts=value.Split('.');var fraction=parts.Length==2?parts[1].TrimEnd('0'):"";return parts[0]+(fraction.Length>0?"."+fraction:"");}
        if(Number(receipt.Amount)!=a.Movements[0].Quantity.ToString("0.############################",CultureInfo.InvariantCulture) ||
            receipt.Type=="swap" && receipt.CounterAmount is not null && Number(receipt.CounterAmount)!=a.Movements[1].Quantity.ToString("0.############################",CultureInfo.InvariantCulture))
            throw new ArgumentException("Accounting quantities do not match verified receipt.");
        // Movement order: swap input first, output second. No ticker-based matching.
    }
    sealed class Book(string network, string asset, string symbol)
    {
        public string Network = network, Asset = asset, Symbol = symbol;
        public decimal Quantity, Cost, Realized, ClosedCost;
        public decimal? Entry;
        public bool BasisKnown = true, RealizedKnown = true, BalanceKnown = true;
    }
    static decimal? Percent(decimal? value, decimal denominator) => value is not null && denominator > 0 ? checked(value.Value / denominator * 100) : null;
    public static PortfolioPosition[] Positions(IEnumerable<AccountTransaction> receipts, IEnumerable<PositionPrice> prices, DateTimeOffset now)
    {
        var allReceipts = receipts.ToArray();
        bool incomplete = allReceipts.Any(r=>r.Status=="confirmed" && r.Accounting is null);
        var rows = allReceipts.Where(r => r.Status == "confirmed" && r.Accounting is not null).OrderBy(r => r.Accounting!.Sequence).ToArray();
        if (rows.Select(r => r.Accounting!.Sequence).Distinct().Count() != rows.Length) throw new InvalidOperationException("Ambiguous accounting sequence.");
        var books = new Dictionary<string, Book>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            Validate(row); var a = row.Accounting!;
            for (int i = 0; i < a.Movements.Length; i++)
            {
                var m = a.Movements[i]; var id = Identity(m.Network, m.AssetRef);
                if (!books.TryGetValue(id, out var b)) books[id] = b = new(m.Network, m.AssetRef, m.Symbol);
                bool incoming = row.Type is "buy" or "receive" || row.Type == "swap" && i == 1;
                if (incoming)
                {
                    decimal? cost = row.Type == "receive" ? a.TransferredCostBasisUsd :
                        a.NotionalUsd is { } value && a.FeeUsd is { } fee ? checked(value + fee) : null;
                    if (b.Quantity == 0 && b.BalanceKnown) { b.Cost = 0; b.BasisKnown = true; b.Entry = null; }
                    b.Quantity = checked(b.Quantity + m.Quantity);
                    if (cost is null) b.BasisKnown = false;
                    else { b.Cost = checked(b.Cost + cost.Value); b.Entry ??= cost / m.Quantity; }
                }
                else
                {
                    bool sale = row.Type is "sell" or "swap";
                    decimal removed = b.Quantity >= m.Quantity && b.Quantity > 0 ? checked(b.Cost * m.Quantity / b.Quantity) : 0;
                    if (!b.BalanceKnown || b.Quantity < m.Quantity) { b.BalanceKnown = false; b.BasisKnown = false; }
                    if (sale)
                    {
                        // Swap fees enter the output's acquisition basis once.
                        decimal? proceeds = a.NotionalUsd is { } value && a.FeeUsd is { } fee ? checked(value - (row.Type == "swap" ? 0 : fee)) : null;
                        if (!b.BasisKnown || proceeds is null) b.RealizedKnown = false;
                        else { b.Realized = checked(b.Realized + proceeds.Value - removed); b.ClosedCost = checked(b.ClosedCost + removed); }
                    }
                    b.Quantity = checked(b.Quantity - m.Quantity); b.Cost = checked(b.Cost - removed);
                    if (b.Quantity == 0 && b.BalanceKnown) { b.Cost = 0; b.BasisKnown = true; b.Entry = null; }
                }
            }
        }
        var quotes = new Dictionary<string, PositionPrice>(StringComparer.Ordinal);
        foreach (var p in prices)
        {
            var key = Identity(p.Network, p.AssetRef);
            if (p.PriceUsd <= 0 || p.ObservedAt > now || p.ObservedAt < now.AddSeconds(-90)) continue;
            if (!quotes.TryGetValue(key, out var old) || p.ObservedAt > old.ObservedAt) quotes[key] = p;
        }
        return books.Select(pair =>
        {
            var b = pair.Value;
            decimal? balance = b.BalanceKnown && !incomplete ? b.Quantity : null;
            decimal? value = balance == 0 ? 0 : balance is { } q && quotes.TryGetValue(pair.Key, out var p) ? checked(q * p.PriceUsd) : null;
            decimal? unrealised = b.BasisKnown && b.BalanceKnown && value is { } v ? checked(v - b.Cost) : null;
            decimal? realized = b.RealizedKnown && !incomplete ? b.Realized : null;
            decimal? total = unrealised is { } u && realized is { } r ? checked(u + r) : null;
            return new PortfolioPosition(b.Network, b.Asset, b.Symbol, balance, value,
                b.BasisKnown && b.BalanceKnown && !incomplete && b.Quantity > 0 ? b.Cost / b.Quantity : null,
                b.BasisKnown && b.BalanceKnown && !incomplete ? b.Entry : null,
                unrealised, Percent(unrealised, b.Cost), realized, Percent(realized, b.ClosedCost), total,
                Percent(total, checked(b.ClosedCost + b.Cost)),
                b.BasisKnown && b.BalanceKnown && !incomplete ? b.Cost : null, b.RealizedKnown && !incomplete ? b.ClosedCost : null,
                incomplete || !b.BalanceKnown ? "Incomplete movement history; balance and returns are unknown." : !b.BasisKnown || !b.RealizedKnown ?
                "Transferred or unreconciled cost basis is unknown; no zero-cost assumption was made." : value is null ?
                "A fresh price for this exact deployment is unavailable." : "Position values in USD. Returns include recorded trading fees.");
        }).ToArray();
    }
    public static AccountPerformance Performance(IEnumerable<AccountTransaction> receipts, IEnumerable<PortfolioValuation> valuations,
        IEnumerable<PositionPrice> prices, string range, DateTimeOffset now)
    {
        TimeSpan? window = range switch { "1h" => TimeSpan.FromHours(1), "1d" => TimeSpan.FromDays(1), "1w" => TimeSpan.FromDays(7),
            "1m" => TimeSpan.FromDays(30), "1y" => TimeSpan.FromDays(365), "all" => null, _ => throw new ArgumentException("Invalid performance range.") };
        var all = receipts.ToArray(); var positions = Positions(all, prices, now);
        decimal? Sum(Func<PortfolioPosition, decimal?> selector) => all.Any(r => r.Status == "confirmed" && r.Accounting is null) ||
            positions.Length == 0 || positions.Any(p => selector(p) is null) ? null : positions.Sum(p => selector(p)!.Value);
        decimal? Ratio(decimal? numerator, decimal? basis) => basis is { } b ? Percent(numerator,b) : null;
        var remainingBasis=Sum(p=>p.BasisUsd);var disposedBasis=Sum(p=>p.RealizedBasisUsd);
        var metrics = new PortfolioMetrics(Sum(p => p.UnrealisedUsd), Ratio(Sum(p=>p.UnrealisedUsd),remainingBasis),
            Sum(p => p.RealizedUsd), Ratio(Sum(p=>p.RealizedUsd),disposedBasis), Sum(p => p.TotalReturnUsd),
            Ratio(Sum(p=>p.TotalReturnUsd),remainingBasis is { } a && disposedBasis is { } b ? checked(a+b) : null));
        var ordered = valuations.OrderBy(v => v.At).ToArray();
        if (ordered.Any(v => v.ValueUsd < 0 || v.At > now) || ordered.Select(v => v.At).Distinct().Count() != ordered.Length)
            throw new ArgumentException("Invalid valuation history.");
        var start = window is null ? DateTimeOffset.MinValue : now - window.Value;
        var anchor = ordered.LastOrDefault(v => v.At <= start);
        var selected = ordered.Where(v => v.At > start).ToList();
        // Do not fabricate a boundary point. Include the last real baseline, if any.
        if (anchor is not null && start-anchor.At<=TimeSpan.FromSeconds(90)) selected.Insert(0, anchor);
        decimal? pnl = null, percent = null;
        if (selected.Count >= 2 && (window is null || anchor is not null && start-anchor.At<=TimeSpan.FromSeconds(90)))
        {
            var first = selected[0]; var last = selected[^1];
            pnl = checked(last.ValueUsd - first.ValueUsd - (last.CumulativeExternalFlowUsd - first.CumulativeExternalFlowUsd));
            var seconds = (decimal)(last.At - first.At).TotalSeconds;
            decimal denominator = first.ValueUsd;
            for (int i = 1; i < selected.Count; i++)
                denominator = checked(denominator + (selected[i].CumulativeExternalFlowUsd - selected[i - 1].CumulativeExternalFlowUsd) *
                    (decimal)(last.At - selected[i].At).TotalSeconds / seconds);
            percent = Percent(pnl, denominator);
            if (last.At < now.AddSeconds(-90)) { pnl = null; percent = null; }
        }
        var chart=selected.Count<=1026?selected.ToArray():selected.Chunk((int)Math.Ceiling(selected.Count/512d))
            .SelectMany(chunk=>new[]{chunk.MinBy(v=>v.ValueUsd)!,chunk.MaxBy(v=>v.ValueUsd)!})
            .Append(selected[0]).Append(selected[^1]).DistinctBy(v=>v.At).OrderBy(v=>v.At).ToArray();
        return new(chart, metrics, pnl, percent,
            "Values are shown in USD. Period PnL excludes deposits and withdrawals. The performance breakdown shows all-time returns; incomplete data appears as —.");
    }
}
