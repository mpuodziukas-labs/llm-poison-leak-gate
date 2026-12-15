PYTHON ?= python3

.PHONY: test mutants regen

# what CI runs, minus the mutant pass: case table, then the pytest suite
test:
	$(PYTHON) evaluate.py
	$(PYTHON) -m pytest -q -p no:cacheprovider

# plants every seeded defect in a throwaway copy of the gate; exit 0 only if all are killed
mutants:
	$(PYTHON) mutants.py

# rebuilds cases/ from the hand-written answer key
regen:
	$(PYTHON) make_cases.py

.PHONY: selftest
selftest: mutants  ## planted-bug run: every planted bug must be caught
