# Stock benchmark: repeatable deviations, not a release pass

Stock engine tested: c681b58d72137dc639bf5c711fc484816a8fe4f0. Ordinary Windows x64 Ryzen host, default affinity. The full stock command and confirmation passed sample-density admission; no concurrent toolchain build was observed by the sampler. This is not a blanket claim that Windows was otherwise idle.

| Ratio | First | Confirmation | Intel-recorded reference and band |
| --- | ---: | ---: | --- |
| decode_share | 0.5412 | 0.5417 | 0.5437 ±7% |
| straight_vs_hot | 1.0712 | 1.0768 | 0.9308 ±4% |
| cold_vs_hot | 1.6458 | 1.6773 | 1.5191 ±11% |
| modelled_share | 1.0822 | 1.0845 | 1.0197 ±5% |

**Stock exit 1:** straight_vs_hot and modelled_share reproduced out of band in the same direction. This is not the previous inconclusive exec_check refusal and does not mean every instruction slowed down. The stale engine fingerprint remains a distinct gate failure. The record and thresholds were not changed.

**Optimization screen:** all six alternating baseline/candidate pairs ran to completion with the already state-checked decoded-next-IP binaries (source 60f43c9f). Of 84 workload/process rows, 75 failed the fixed replication requirement. These pairs do not support either a win or a loss; the runtime patch was not promoted. Do not select only the fastest pair.

**Affinity diagnostic:** same stock executable, normal system settings; only the diagnostic child was pinned. Across four process starts per condition, exec_check reproduced on 0/4 default and 3/4 single-LP runs; all seven workloads reproduced on 0/4 and 3/4, respectively. The predeclared criterion for advancing single-LP validation was not met. This is not an alternative release gate.

Independent replay: extract verify-stock.py and verify-affinity.py next to one another and run each with the companion [archive](c681b58d-stock-repeatability.zip) as its argument. Both recheck the sample densities and receipts in their own scope; offline verification does not attest host idleness. Archive SHA-256: `29b9c2a22a1bb8616ce78f5e78bcf14730e8a23f84607b5b021e15b5a4350f7a`. OpenSpec 3.3/4.3/5.2 remain open; no VectRE change, performance promotion, full-gate pass or push.
