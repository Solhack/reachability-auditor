# Juice Shop Benchmark

## Environment

- Benchmark: [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), master
- Juice Shop version: `20.5.0`
- Node.js: `26.14.0`
- npm: `11.21.3`
- Platform: Windows

## Results

The audit dependency and reachability checks completed against a fresh shallow
clone with `npm ci --ignore-scripts`:

| Metric | Result |
| --- | ---: |
| npm dependencies mapped | 943 |
| Source files scanned | 228 |
| Entrypoints detected | 50 |
| Advisories queried (OSV) | 40 |
| Advisories with call sites | 24 |
| Advisories with reachable sites | 23 |
| Total candidate call sites | 804 |
| Total reachable call sites | 487 |
| Candidate limit reached | Yes |
| npm audit vulnerabilities | 65 |

The `npm audit` reported 65 vulnerabilities after dependency installation:

- 10 critical
- 28 high
- 25 moderate
- 2 low

## Top 5 Advisories by Reachable Call Sites

| Advisory ID | Package | Severity | Call Sites | Reachable |
| --- | --- | --- | ---: | ---: |
| GHSA-qhr7-859c-m2p7 | brace-expansion | high | 60 | 60 |
| GHSA-g3hv-75wg-m249 | minimatch | moderate | 56 | 45 |
| GHSA-rg76-677x-56q9 | crypto-js | critical | 56 | 44 |
| GHSA-37g9-w4hg-h9qr | ws | high | 60 | 40 |
| GHSA-c475-qrg2-pj4r | basic-ftp | high | 60 | 39 |

## All Advisories Scanned

| Advisory ID | Package | Severity | Call Sites | Reachable | Verdict |
| --- | --- | --- | ---: | ---: | --- |
| GHSA-q69g-4hcv-6jg4 | @cyclonedx/cyclonedx-npm | — | 2 | 0 | CAND |
| GHSA-v75r-vx73-82pj | @cyclonedx/cyclonedx-npm | — | 11 | 1 | REACH |
| GHSA-2883-xcg3-v3hh | js-yaml | — | 34 | 6 | REACH |
| GHSA-5p4m-2wfm-xmqj | js-yaml | — | 60 | 27 | REACH |
| GHSA-gxm5-99cw-xjw9 | @fastify/busboy | — | 0 | 0 | NONE |
| GHSA-x8mw-p69m-v3mx | @fastify/busboy | — | 5 | 4 | REACH |
| GHSA-vpq2-c234-7xj6 | @tootallnate/once | — | 0 | 0 | NONE |
| GHSA-6j4f-fj2g-mc7p | brace-expansion | — | 1 | 1 | REACH |
| GHSA-q2hr-2g5m-vwhr | brace-expansion | — | 39 | 11 | REACH |
| GHSA-qhr7-859c-m2p7 | brace-expansion | high | 60 | 60 | REACH |
| GHSA-c859-jr93-m5j4 | minimatch | — | 60 | 26 | REACH |
| GHSA-g3hv-75wg-m249 | minimatch | moderate | 56 | 45 | REACH |
| GHSA-rvg8-pwq2-xj7q | base64url | — | 0 | 0 | NONE |
| GHSA-5pm8-86m8-9m6r | basic-ftp | — | 60 | 37 | REACH |
| GHSA-c475-qrg2-pj4r | basic-ftp | high | 60 | 39 | REACH |
| GHSA-r4jh-29pc-gfqr | basic-ftp | — | 60 | 26 | REACH |
| GHSA-27r3-jxmh-p828 | body-parser | — | 0 | 0 | NONE |
| GHSA-37g9-w4hg-h9qr | ws | high | 60 | 40 | REACH |
| GHSA-vc2v-76pw-4v95 | compression | — | 0 | 0 | NONE |
| GHSA-ghv9-86vm-4v8m | cross-spawn | — | 18 | 12 | REACH |
| GHSA-rg76-677x-56q9 | crypto-js | critical | 56 | 44 | REACH |
| GHSA-xwcq-pm8m-c4vf | crypto-js | — | 60 | 39 | REACH |
| GHSA-v775-f652-7rv6 | engine.io | — | 60 | 29 | REACH |
| GHSA-6g6m-m6h5-w9gf | express-jwt | — | 0 | 0 | NONE |
| GHSA-8cf7-32gw-wr33 | jsonwebtoken | — | 3 | 3 | REACH |
| GHSA-c7hr-j4mj-j2w6 | jsonwebtoken | — | 1 | 1 | REACH |
| GHSA-hjrf-2m68-5959 | jsonwebtoken | — | 13 | 13 | REACH |
| GHSA-qwph-4952-7xr6 | jsonwebtoken | — | 13 | 13 | REACH |
| GHSA-4p3w-j4w9-5jqw | moment | — | 0 | 0 | NONE |
| GHSA-333x-w4r6-6crp | fast-uri | — | 0 | 0 | NONE |
| GHSA-5jgf-p345-68v8 | fast-uri | — | 0 | 0 | NONE |
| GHSA-f65p-4m7j-42xc | fast-uri | — | 0 | 0 | NONE |
| GHSA-fph4-wmhf-6fwf | fast-uri | — | 0 | 0 | NONE |
| GHSA-hrr3-gc8f-f4qj | fast-uri | — | 0 | 0 | NONE |
| GHSA-jqff-g426-hqxp | fast-uri | — | 0 | 0 | NONE |
| GHSA-qw65-cvwx-89v3 | fast-uri | — | 6 | 5 | REACH |
| GHSA-w74x-v6f9-j3xg | fast-uri | — | 0 | 0 | NONE |
| GHSA-wjr9-j795-jxcr | fast-uri | — | 6 | 5 | REACH |
| GHSA-xhq7-xmqj-769h | fast-uri | — | 0 | 0 | NONE |
| GHSA-5v7r-6r5c-r473 | file-type | — | 0 | 0 | NONE |

Verdict key: **REACH** = reachable call sites found; **CAND** = call sites found but none reachable from an entrypoint; **NONE** = no call sites for the advisory's symbols.

## Signal-to-Noise

Of the 40 advisories OSV returned for juice-shop's dependency tree:

- **23 / 40 (57.5%)** had at least one call site reachable from a detected entrypoint — these are the ones worth LLM verification.
- **1 / 40 (2.5%)** had call sites but none reachable (dead-code / build-tool only).
- **16 / 40 (40%)** had zero call sites — the vulnerable symbol is absent from the application source entirely.

This means the static pre-filter alone eliminates ~40% of advisories before spending a single LLM token, and flags the remaining 60% for deeper inspection.

## Commands

```bash
# clone + install
git clone --depth=1 https://github.com/juice-shop/juice-shop.git
cd juice-shop
npm ci --ignore-scripts

# run benchmark (from reachability-auditor/)
python benchmark_juice_shop.py --repo ../juice-shop
```
