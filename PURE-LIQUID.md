# Pure Liquid

**The money layer of this chain**

Douglas Butner, AKA Gudasol  
Tetra Grids, LLC  
Maryland, United States

v2.0.0

This paper is the money: how a token can be sold back into what it claimed to be, how liquidity stays elastic across more than one range, and how the people who post that liquidity elect the producers.

> If the reserve can walk away, it is not a reserve.

---

## Why this exists

Most "backed" tokens fail a child's test. Can I sell this for the thing on the label? Does anyone get paid because the token *moved*, or only because a story was told?

We already ran a public answer to the first half of that test. A community market on XPR became the number one volume community project on Antelope, and the number one locked stablecoin liquidity on that network. That work used a transfer tax and reflections. This paper keeps the vault and drops the tax. No reflective token. No Flex stream. The market is a Uniswap v4 style pool with hooks, native on this chain.

I will define every term before I lean on it.

The token in this paper is **PURE**.

---

## 1. The problem with "backed"

What people call backing is usually:

- A mint with a hidden key.
- A pool the team can empty.
- A wrap with a story, and no inventory here to sell into.

That is not backing. That is a screenshot.

A second failure is thinner. A launch puts the whole supply in one band, or in one full-range smear from zero to infinity. One band is brittle. A full-range smear marks a nation-sized value on units nobody paid that price for. Elasticity needs more than one range, and it needs a way to buy inventory back after a range has done its work.

---

## 2. Ranged liquidity

**Ranged liquidity** means a pool that is only a market inside a price band. Below the floor or above the ceiling, the position sits as one asset and earns no swap fees until price comes home.

This is the Uniswap v3 and v4 idea. Capital is placed where the market actually is. A **range** is a gift on the first buy, and inventory left for a later curve.

This chain runs that market with **hooks**. A hook is code that sits on the pool and runs at named moments: before a swap, after a swap, when liquidity is added, when fees are taken. The pool still prices the trade. The hook decides what happens to fees, locks, buybacks, and range updates.

The hooks this paper uses:

1. **Range lock.** Protocol inventory cannot leave its band until the rules of that band say so.
2. **Fee split.** Quote-side fees split. PURE-side fees go to liquidity providers.
3. **DCA buyback.** Quote that is marked for buyback is streamed back into PURE over time, not dumped in one swap.
4. **Range ratchet.** One backing band can lift its ceiling when spot runs far enough above it.
5. **Lock multiplier.** A liquidity provider who locks longer takes a larger share of LP fees.

---

## 3. Lock

**Locked** means the inventory cannot be removed until a stated time. The lock may be extended. It may not be shortened by privilege. Traders may still trade against it. Fees may still be taken. The core cannot be rugged.

That is the reserve. You can read the pool, the band, and the end of the lock.

Protocol ranges that seed PURE start locked. Community liquidity providers choose their own lock. Longer locks earn more of the fee stream. The schedule is in section 8.

---

## 4. Pure Liquid

A token is **Pure Liquid** when:

1. **Full supply starts in the vault.** At launch, the entire PURE supply is the token side of the protocol ranges.
2. **Those ranges are locked.**
3. **Circulation is purchase.** Units leave when someone swaps the quote asset in. Holders do not receive newly printed units.
4. **Redemption is the same pools.** You recover the quote by selling back. The quote still in the curve is the backing.

A farm with a burn and no vault is not Pure Liquid. Do not blur that line.

Backing is not a bank, not a printer, not a fraction, not a letter from a custodian. It is locked inventory plus what the market has left in the ranges.

The protocol posts the PURE. After that, anyone may buy PURE, and anyone may add liquidity to a range. Community liquidity is how the market thickens. It is also how a person earns a vote in delegated proof of liquidity.

---

## 5. Bridged quote, one version

Assets that arrive from another chain come through a **permissionless bridge**, one to one. One coin locked there, one wrapped unit here. There is no second twin, no extra wrap with a different claim.

Those wrapped assets are the first quote markets. PURE is ranged against them. You sell PURE back into the wrapped asset. The wrapped asset is the thing on the label.

Listing a new quote market is a holder vote. Section 11.

---

## 6. Default launch ranges

Each launch sets its own bands. The default template, in quote-side market capitalization of PURE:

| Share of PURE supply | Band | Role |
| --- | --- | --- |
| 8.82% | $8k to $33.9k | Staged. When cleared, quote goes to DCA buyback. |
| 14.71% | $33.9k to $144k | Staged. When cleared, quote goes to DCA buyback. |
| 23.53% | $144k to $984k | Staged. When cleared, quote goes to DCA buyback. |
| 38.24% | $984k to $6.74M | Staged backing. When cleared, quote stays in this range. |
| 14.7% | Full range, min tick to Uniswap v4 max tick | Always-on floor and ceiling. |

The five shares sum to 100%.

**Cleared** means price has walked through the band. The position is no longer a two-sided market. It sits as quote.

The first three bands are a ladder. They sell PURE into the market as price rises. When a band clears, all of that quote is staged into the DCA hook and used to buy PURE back. The bought PURE goes to the treasury.

The fourth band is different. When it clears, the quote stays in that same range as backing. It does not stream into buyback. The range does not move until spot is at least twice the top of the range. Then the top tick moves 50% higher, which is the middle of the gap between spot and the old top. The bottom tick stays. Example: top at $6.74M, spot at $13.48M, new top at $10.11M. If spot later reaches twice the new top, the same rule can fire again.

The full-range share is the market that never fully clears. It is thin on purpose. It keeps a path from the first tick to the last tick so the book cannot go blank.

Multiple ranges are the elasticity. A single locked band can be bought out and then sit idle. A ladder can be bought out, bought back, and posted again by the people who choose to LP.

---

## 7. Fees and the DCA hook

A swap pays a fee in the asset that entered the pool.

**PURE-side fees** go entirely to liquidity providers.

**Quote-side fees** split at an adjustable ratio. Default:

- **20%** buys PURE through the DCA hook. The bought PURE goes to the treasury. The treasury funds proposals.
- **80%** pays the liquidity providers.

The DCA hook is the Uniswap v4 TWAMM pattern. A buyback order is deposited with a duration. The hook swaps a slice as the first pool action of each interval, before ordinary swaps in that interval. Large buybacks do not smash the book in one print. The market has time to meet them.

The same hook takes the cleared quote from the first three launch bands. That quote is not a fee. It is inventory that finished its first job. Streaming it back into PURE is how a cleared range becomes support, then treasury, without a single market order.

Anyone can read the ratio, the open DCA orders, and the treasury balance.

---

## 8. Liquidity providers and lock multipliers

After launch, anyone may add liquidity to a range. An LP earns the LP share of fees while price is inside their band.

Lock length multiplies that share. The extras sit on top of the base share:

| Lock | Extra | Fee share |
| --- | --- | --- |
| None stated | 0 | 1.00x |
| 3 months | +0.25 | 1.25x |
| 1 year | +0.50 | 1.50x |
| 2 years | +1.00 | 2.00x |

A two-year lock earns twice the fee weight of an unlocked position of the same size. The lock may be extended. It may not be cut short.

These multipliers pay for time. Time is what keeps the book from vanishing the hour after a spike.

LP positions also carry vote weight. That is the next section. Fee share and vote weight are related because both start from posted liquidity. They are not the same number. Fees follow the lock multiplier. Producer votes follow the liquidity position as the DPoL rules count it.

---

## 9. Delegated proof of liquidity

**Delegated proof of liquidity (DPoL)** elects block producers from liquidity, then scales that election by how much PURE each producer has staked.

The people who provide liquidity earn their fees. They also receive a vote. The size of the LP position is the size of the vote. They delegate that vote to the producers they want.

A producer with zero staked PURE receives zero effective votes, even if LPs delegated a large share to that producer. Stake and delegation multiply. The multiply is ranked, not a raw ratio of stake sizes.

Producers are ranked by staked PURE, highest first:

| Stake rank | Efficacy |
| --- | --- |
| 1 | 100% |
| 2 | 95% |
| 3 | 90% |
| ... | minus 5% per rank |
| 20 | 5% |
| 21 and below | 1% |
| Zero PURE staked | 0% |

Effective votes for a producer equal delegated DPoL votes times that rank's efficacy.

If you hold the most staked PURE, you keep 100% of the DPoL delegated to you. If you are 20th, you keep 5%. If you are 21st among producers who have staked, you keep 1%. Rank without stake does nothing.

THORChain taught a related lesson: liquidity needs security capital sitting under it, and the native asset is what nodes bond. Read that design, then notice the difference. THORChain keeps public delegation narrow. This chain wants LPs to name producers in the open. The brake is the rank table. A popular producer who staked nothing cannot convert that popularity into schedule weight.

This paper describes DPoL as the election. It does not carry over attention tokens from other repos.

---

## 10. What a PURE holder gets

A circulating PURE holder gets three things:

1. **Redemption.** Sell back into the ranges. The quote still in the curve is the exit.
2. **Buyback support.** Quote fees and cleared ladder inventory stream back into PURE through the DCA hook.
3. **A vote on proposals.** Holders decide which assets receive additional pools, and which proposals earn part of the treasury.

Idle holding is not a wage. There is no transfer tax, no reflection pool, no splash to wallets. Income from use goes to the people who posted the liquidity, and to a treasury that holders steer.

If you can explain that split to a houseplant, you have the paper: LPs keep the book, holders steer the surplus, producers need both LP votes and PURE stake.

---

## 11. Proposals and the treasury

The treasury holds PURE bought by the DCA hook. Holders vote which proposals may spend it.

The same holder vote lists new quote markets: which wrapped assets, or which native assets, receive a PURE pool.

A proposal that cannot name its spend, its pool, or its range is not ready.

---

## 12. What this is not

Pure Liquid is not a reflection token. It is not a promise of yield for sitting still. It is not one locked band pretending to be a whole market. It is not a wrap with two tickers for one coin.

Ranges can still lose to price. What they cannot do, while locked, is vanish because someone had a key.

---

## References

- Uniswap v3 Core: ranged liquidity
- Uniswap v4: hooks, including TWAMM / DCA execution as the first pool action of an interval
- THORChain whitepaper and cryptoeconomic paper (May 2020): continuous liquidity, bonded security under pooled assets
- THORChain: Continuous Liquidity Pools

---

*© Tetra Grids, LLC. Pure Liquid carries market risk. Ranges can still lose to price. What they cannot do, while locked, is vanish because someone had a key.*
