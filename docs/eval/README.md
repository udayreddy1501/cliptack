# Sensitive-clip guard: evaluation

`gen_positives.py` writes 5,500 synthetic look-alike secrets (500 per detector),
all random and never issued by any vendor. The benchmark test reads them, plus a
corpus of ordinary text, and prints time per scan, recall and false positives:

```bash
python3 docs/eval/gen_positives.py          # writes positives.tsv
find <dirs of ordinary text> -type f > corpus.txt
cd src-tauri
SENSITIVE_POSITIVES=../positives.tsv SENSITIVE_CORPUS=../corpus.txt \
  cargo test --release --lib sensitive_bench -- --ignored --nocapture
```
