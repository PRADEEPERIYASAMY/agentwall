Discarded run (2026-12-06, 16:10-18:00). Not used in any table.
Reasons: (1) 40 parallel jobs exceeded the OpenAI tokens-per-minute limit, so 183 episodes ended in
429 errors and 60 in connection errors; (2) the account ran out of credits at ~17:55, aborting every
remaining job; (3) before a naming fix, shards of different defenses wrote the same file name, so
32 finished shards were overwritten. Only banking/tool_filter (3 runs x 4 shards, 0 errors) was kept
(results/llm2/merged). Everything else was re-run in results/llm3 with 14 parallel jobs, retries and
per-job spend caps.
