# Bug-bounty safe scan

SentinelAI 0.7 adds narrowly bounded automation for two HackerOne program profiles.
The policy snapshot was checked on 2026-09-18. Re-read the live program page before
every run because scope and automation rules can change without a code release.
Current policy pages: [Kong on HackerOne](https://hackerone.com/kong?type=team) and
[Arc on HackerOne](https://hackerone.com/arc-bbp?type=team).

## Supported profiles

| Profile | Accepted targets | Automated traffic |
| --- | --- | --- |
| Kong HackerOne | `konghq.com`, `developer.konghq.com`, `app.insomnia.rest`, `us.identity.konghq.com`, `cloud.konghq.com`, and subdomains of `api.konghq.com` | One unauthenticated GET, no redirect following or response-body inspection |
| Arc testnet RPC | `rpc.testnet.arc.network` and `rpc.drpc.testnet.arc.network` only | Four sequential JSON-RPC POSTs: `eth_chainId`, `net_version`, `web3_clientVersion`, and `eth_blockNumber` |

Arc mainnet, other Arc sites, arbitrary RPC methods, nonstandard ports, credentials,
fragments and redirect destinations are rejected. Each Arc response is limited to
32 KiB. The public service's SSRF, request-rate and concurrency protections also
remain active.

## How to use it

1. Open the live HackerOne program page and verify the exact target is still in
   scope and that the planned automation is permitted.
2. Select **Bug-bounty safe scan**, choose the matching profile and enter the exact
   HTTPS target.
3. Confirm that you re-read the current policy and that you are authorized.
4. Run the scan and review method-level or header evidence.
5. Treat every result as an observation. Manually establish a reproducible,
   policy-eligible security impact before considering a submission.
6. Download the HackerOne draft. Complete its title, reproduction and impact gaps;
   do not submit raw scanner output.

## Intentionally excluded

SentinelAI does not brute-force credentials, enumerate subdomains, sweep ports,
inject payloads, exploit targets, alter blockchain state, bypass authentication,
test other users' data or mass-scan assets. These are not appropriate additions to
an unrestricted public scanner and may violate program rules or applicable law.
