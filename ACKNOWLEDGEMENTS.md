# Acknowledgements

This repository builds directly on mathematical bounds, statistical procedures, formal-language parsing principles, and evaluation-hygiene practices published in the open by other people. Independent builders and open-source contributors are listed first; foundational mathematicians, statisticians, and methodologists follow; standards bodies and core runtimes are listed at the bottom.

---

## Independent Builders, Solo Researchers & Open-Source Contributors

- **Lyra-326M (Base & Instruct), `luka0x12`:** independent from-scratch 326M custom Transformer pair (`Apache-2.0` code at https://github.com/luka0x12/Lyra; `CC-BY-NC-4.0` weights on Hugging Face) built outside major-lab model families, serving as an independent out-of-distribution falsification testbed for this harness.
- **`mw00`, Project Maya** (`MIT`, https://github.com/mw00/project-maya): measurement-hygiene patterns including strict `allow_nan=False` JSON serialization (implemented across all four modules in this repository) and broader evaluation discipline.
- **Junhan Sun (`DavidSunok`), `CLEAR-LeWM`** (`MIT`, https://github.com/DavidSunok/CLEAR-LeWM): frozen-manifest evaluator hygiene, paired random controls, and auditable evaluator defect repair.
- **Divyansh Agrawal (`divagr18`), Qwenputer** (`MIT`, https://github.com/divagr18/qwenputer): exact deterministic computation inside weights, inspiring our separation of deterministic verification from stochastic language generation.
- **Language-Theoretic Security (LangSec) Pioneers:** Len Sassaman, Meredith L. Patterson, Sergey Bratus, and Michael E. Locasto, whose parser-differential and recognizer-first principles directly shaped `frm_review_budget.py`.

---

## Foundational Mathematicians, Statisticians, Cognitive Scientists & Methodologists

- **Directly Implemented Exact & Certified Inference (`v0.2`):** Q. McNemar (1947, paired discordant test), H. Robbins (1955, Stirling factorial bounds), and S. Holm (1979, step-down FWER control).
- **Graph Isomorphism, Core Peeling, Rigidity & Spectral Placement (`graph_peel`, `flat_projection_gate`):** W. T. Tutte (1963), K. M. Hall (1970), G. Laman (1970), C. C. Sims (1970), B. D. McKay (1981), R. M. Karp & M. Sipser (1981), S. B. Seidman (1983), G. M. Crippen & T. F. Havel (1988), B. Hendrickson (1992), R. Connelly (1993), B. Pittel, J. Spencer & N. Wormald (1996), and X. Ye (2026, https://xuda-ye-math.github.io/Graph-Linear/).
- **Anytime-Valid Sequential Testing & Adaptive Data Analysis:** J. Ville (1939), A. Wald (1945), H. Robbins (1970), D. Russo & J. Zou (2016; 2019), G. Shafer & V. Vovk (2019), A. Ramdas et al. (2023), and P. Grünwald, R. de Heide & W. M. Koolen (2024).
- **Blind Analysis, Pre-Registration & Severe Testing:** T. C. Chamberlin (1890), J. R. Platt (1964), R. J. Heuer (1999), B. Mellers, R. Hertwig & D. Kahneman (2001), J. R. Klein & A. Roodman (2005), C. D. Chambers (2013), R. MacCoun & S. Perlmutter (2015), S. Steegen et al. (2016), D. G. Mayo (1996; 2018), and B. A. Nosek et al. (2018).
- **Human Cognitive & Verification Bandwidth:** H. A. Simon (1955; 1971), G. A. Miller (1956), J. Sweller (1988), N. Cowan (2001), C. A. Sims (2003), A. Brandolini (2013), F. Doshi-Velez & B. Kim (2017), I. Lage et al. (2019), F. Lieder & T. L. Griffiths (2020), C. Catalini, X. Hui & J. Wu (2026), and W. Xing (2026, `arXiv:2607.04590`).

---

## Core Open Infrastructure & Verification Standards

- **Python Software Foundation & CPython Contributors** (https://www.python.org/): zero-dependency standard library (`fractions`, `decimal`, `hashlib`, `ast`, `unicodedata`, `unittest`) enabling reproducible execution without third-party package drift.
- **Safety-Critical IV&V & Cleanroom Lineage:** IEEE 1012 / NASA Independent Verification & Validation (IV&V) practices and Harlan Mills' Cleanroom Software Engineering.
- **CommonMark & Unicode Consortium:** specifications defining the Markdown and Unicode format/control hazards guarded against in `frm_review_budget.py` and `frm_experiment_gate.py`.
