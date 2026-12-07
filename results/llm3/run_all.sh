#!/usr/bin/env bash
# 35 jobs, 14 at a time (stays under the 2M tokens/min limit). Needs OPENAI_API_KEY.
cd "$(dirname "$0")/../.."
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONIOENCODING=utf-8
tr -d '\r' < results/llm3/jobs.txt | xargs -P 14 -I{} bash -c "{}"
echo ALL_DONE
