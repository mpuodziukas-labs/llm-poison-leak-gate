# Controls

This is a control template, not an operating control. Each row names a NIST control this repo supports and the command that shows it. "Supports" means the repo is evidence toward the control. It does not mean that any system has put the control in place or that the control works there.

<!-- controls:begin sha=20e367ea -->
| framework | control | control title | what this repo does | proving command |
|---|---|---|---|---|
| NIST AI RMF 1.0 | MEASURE 2.7 | AI systems evaluated for trustworthy characteristics | Checks every labeled poisoning and prompt-leak case gets its expected verdict. | `python3 evaluate.py` |
| NIST SP 800-53 Rev 5 | SA-11 | Developer Testing and Evaluation | Runs the case table and pytest suite on the working tree and a fresh clone. | `make test` |
| NIST SP 800-53 Rev 5 | SA-11(7) | Verify Scope of Testing and Evaluation | Seeds defects in gate.py and requires the suite to turn red on each. | `make mutants` |
| NIST SP 800-53 Rev 5 | SI-7 | Software, Firmware, and Information Integrity | Rebuilds the case fixtures byte for byte from the answer key. | `make regen` |
| NIST SSDF (SP 800-218) | PW.8 | Test Executable Code to Identify Vulnerabilities | Runs the case table and pytest suite on the working tree and a fresh clone. | `make test` |
<!-- controls:end -->

The OSCAL file [controls/assessment-results.json](controls/assessment-results.json) also holds the 4 SP 800-53 and AI RMF rows. The receipts-to-oscal tool wrote it in OSCAL 1.1.x from one run of each command. It leaves out the CSF 2.0, SSDF and AI 600-1 rows, because the tool reads only SP 800-53 and AI RMF ids. A script writes this page. To change it, edit the row source and rebuild.
