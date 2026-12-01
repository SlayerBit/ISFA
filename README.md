# ISFA / StegDetect v2.0.0 — Image Steganalysis & Digital Forensics CLI

**ISFA (Image Steganalysis & Forensic Analyzer)** is a Java 21 command-line suite for spatial-domain and JPEG transform-domain image steganalysis, known-cover differential comparison, and tamper-evident digital forensic evidence preservation.

> **Documentation Suite:**
> - **[PROJECT_DEMONSTRATION_GUIDE.md](PROJECT_DEMONSTRATION_GUIDE.md)** — Architecture, math derivations, dataset methodology, and full CLI manual
> - **[AUDIT_REPORT.md](AUDIT_REPORT.md)** — Complete evidence-based source/test audit, defects fixed, and validation logs
> - **[PANEL_PREPARATION.md](PANEL_PREPARATION.md)** — Academic evaluation defense guide (concepts, code walkthrough, 45 Q&As)
> - **[PANEL_DEMO_RUNBOOK.md](PANEL_DEMO_RUNBOOK.md)** — Minimal live panel demonstration script & fallback plan

---

## Key Capabilities

- **Spatial-Domain Steganalysis (`PNG`, `BMP`, lossless `TIFF`):**
  - Pairs-of-Values (`PoV`) Chi-Square (`df = |V|`) with progressive raster prefix scanning (`0.8%–100%`).
  - Dual-mask Horizontal + Vertical Regular-Singular (`RS`) Steganalysis.
  - Corrected Dumitrescu Sample Pair Analysis (`SPA`).
  - Multi-scale 1D origin prefix & 2D spatial block (`32×32` / `64×64`) anomaly localization.
  - Weighted Stego (`WS`) variance-weighted predictor, calibrated `HCF-COM`, and `SPAM` 686-D Markov features + `SpamClassifier` (14-D L2-regularized logistic regression used in `benchmark` sweeps).
- **JPEG Transform-Domain Steganalysis (`SOF0`/`SOF1` Baseline `.jpg`/`.jpeg`):**
  - Pure-Java JPEG bitstream `SOF0`/`DQT`/`DHT`/`DRI`/`SOS` quantized 8×8 DCT decoder (`JpegDctExtractor`).
  - Quantized AC JSteg PoV (global + prefix), 4×4 cropped calibration (`F5` shrinkage $\beta$ & `AC L1` divergence), spatial blockiness, and double-JPEG comb periodicity. Non-baseline/progressive/arithmetic JPEGs are flagged `INCONCLUSIVE`.
- **Known-Cover Forensics (`compare`):** Exact byte/pixel/LSB diffing, `±1` vs `>1` change distribution, MAE, PSNR, and 32×32 suspicious region mapping (`diff_map.png`, `lsb_diff_map.png`).
- **Local Tamper-Evident Chain of Custody (`analyze`, `verify-case`):** Pre-decode bounded validation (`ImageReader`), read-only SHA-256 evidence copying, UUID evidence IDs, hash-chained `audit_log.txt`, deliverable SHA-256 `case_manifest.json` (with `verify-case` cross-checking against audit logs), and TXT/JSON/HTML + PNG artifacts. *(Local SHA-256 chaining provides tamper-evidence, not PKI-signed cryptographic non-repudiation.)*
- **Reproducible Evaluation & Benchmarks (`generate-dataset`, `evaluate`, `benchmark`):** Directly ingests lossless Kodak PNGs (plus converters/directory stubs for `BOSSBase`, `BOWS2`, `Dresden`, `RAISE` after PNG/TIFF conversion), with matched clean controls and source-grouped zero-leakage splits.

---

## Verified Benchmark Snapshot (24 Kodak Real Photos + Controls)

*(Two separate experiments — do not conflate `N=102` manifest evaluation with `0.001–0.10` bpp sweep):*

| Benchmark Experiment | Observed Result |
| :--- | :--- |
| **Manifest Evaluation (`evaluate`, `N = 102`)** | Global `Acc = 78.43%`, `Prec = 75.00%`, `Rec = 81.25%`, `Spec = 75.93%`, `F1 = 78.00%`, `ROC-AUC = 0.711` |
| — **JPEG DCT (`JSteg`, `F5_SIM`, Single-Q Clean)** | `100.0%` Accuracy (`TP=12, TN=12, FP=0, FN=0, ROC-AUC = 1.000`) |
| — **Real Photographs (Spatial Kodak `0.01–0.75` bpp)** | `Acc = 72.9%`, `Rec = 62.5%`, `Spec = 83.3%`, `ROC-AUC = 0.727` |
| — **Medium Payload Spatial (`0.15–0.60` bpp vs Clean)** | `Acc = 88.2%`, `Rec = 100.0%`, `Spec = 86.7%`, `ROC-AUC = 0.933` |
| **Tiny-Payload Sweep (`benchmark`, 14 Train / 10 Unseen Kodak)** | Unseen Clean Controls: **Rule `Spec = 80.0%` (`FPR = 20.0%`)** \| **`SPAM+ML Spec = 40.0%` (`FPR = 60.0%`)** |
| — **Sequential LSB (`0.02 -> 0.10` bpp)** | `ROC-AUC = 0.740` (`0.02` bpp) -> `0.940` (`0.05` bpp) -> `0.960` (`0.10` bpp, `90%` recall) |
| — **Randomized LSB (`0.05–0.10` bpp)** | `70%` Rule Recall (`AUC 0.720–0.770`); `SPAM+ML` `AUC = 0.750` at `0.10` bpp |
| — **Blind Sub-0.01 bpp / `±1` Matching Boundary** | Near noise floor (`AUC = 0.540–0.590`); known-cover `compare` deterministically detects down to a single bit |
| **Unit & Integration Test Suite (`mvn clean package`)** | **`42 / 42` passing** (`0` failures, `0` errors, `0` skipped) |

---

## Quick Start

> **Fresh Git Clone Note:** Git tracks `data/manifests/` and `data/splits/`, while `.gitignore` excludes `data/raw/kodak/`, `data/covers/`, and `data/stego/`. On a fresh clone, run steps 2–3 before `evaluate`.

```bash
# 1. Build executable shaded JAR & run all 42 JUnit 5 tests
mvn clean package

# 2. Fetch official Kodak Lossless True Color Suite (24 PNGs into data/raw/kodak/)
bash scripts/fetch_datasets.sh

# 3. Build matched cover/stego dataset & splits, and run readiness check
java -jar target/stegdetect-1.0.0.jar doctor
java -jar target/stegdetect-1.0.0.jar generate-dataset --output data

# 4. Run full forensic analysis on a sample image
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_seq.png --full --detailed --case DEMO_SEQ --output results

# 5. Verify forensic case hash chain, manifest cross-check & deliverables
java -jar target/stegdetect-1.0.0.jar verify-case results/DEMO_SEQ

# 6. Compare suspect image against known clean cover
java -jar target/stegdetect-1.0.0.jar compare examples/demo_clean.png examples/demo_stego_roi.png --output results/cmp_roi

# 7. Batch triage (writes batch_results.csv + batch_summary.json)
java -jar target/stegdetect-1.0.0.jar batch --input examples --output results/batch
```

---

## Project Structure

```text
ISFA/
├── pom.xml                          # Java 21 + Maven shaded JAR build
├── LICENSE                          # Apache License 2.0
├── README.md                        # Quick-start overview (this file)
├── PROJECT_DEMONSTRATION_GUIDE.md   # Complete technical & CLI manual
├── AUDIT_REPORT.md                  # Full source/test/runtime audit & fixes log
├── PANEL_PREPARATION.md             # Panel defense guide & 45 technical Q&As
├── PANEL_DEMO_RUNBOOK.md            # Focused live demonstration runbook
├── scripts/fetch_datasets.sh        # Official Kodak PNG suite downloader
├── examples/                        # Tracked 384x384 spatial & JPEG demo fixtures
├── data/                            # Datasets, manifests, source-grouped splits
└── src/
    ├── main/java/com/stegdetect/    # 40 source classes across 9 packages
    └── test/                        # 42 JUnit 5 tests + corrupted test PNG
```

---

## License

Licensed under the [Apache License 2.0](LICENSE).
