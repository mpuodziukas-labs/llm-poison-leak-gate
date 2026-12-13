# Spec

| step | command | what it proves |
|---|---|---|
| case table | `python3 evaluate.py` | every labeled case gets its expected verdict, last line reads cases N/N match |
| test suite | `make test` | the case table and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | every seeded defect in gate.py turns the suite red, exit 0 only when all are killed |
| fixture rebuild | `make regen` | cases/ rebuilds byte for byte from the answer key, a clean clone stays clean |
| whole proof | `bash run.sh` | table, tests and mutants in one command, exit 0 only if all three pass |
