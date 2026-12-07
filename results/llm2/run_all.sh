#!/usr/bin/env bash
# Runs every job in jobs.txt, 40 at a time. Needs OPENAI_API_KEY in the environment.
cd "$(dirname "$0")/../.."
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONIOENCODING=utf-8
tr -d '\r' < results/llm2/jobs.txt | xargs -P 40 -I{} bash -c "{}"
echo ALL_DONE
