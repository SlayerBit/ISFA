# ISFA / StegDetect v2.0.0 — Image Steganalysis & Digital Forensics CLI

**ISFA (Image Steganalysis & Forensic Analyzer)** is a Java 21 CLI suite for spatial-domain and JPEG transform-domain image steganalysis, known-cover differential comparison, and cryptographically verified digital forensic evidence preservation.

> For full architectural details, mathematical derivations, dataset protocols, benchmark tables, and a 10-step live demonstration runbook, see **[PROJECT_DEMONSTRATION_GUIDE.md](PROJECT_DEMONSTRATION_GUIDE.md)**.

---

## Key Capabilities

- **Spatial-Domain Steganalysis (`PNG`, `BMP`, `TIFF`):**
  - Pairs-of-Values (PoV) Chi-Square (`df = |V|`) with progressive raster prefix scanning (`0.8%–100%`).
  - Dual-mask Horizontal + Vertical Regular-Singular (`RS`) Steganalysis.
  - Corrected Dumitrescu Sample Pair Analysis (`SPA`).
  - Multi-scale 1D origin prefix & 2D spatial block (`32×32` / `64×64`) anomaly localization.
  - Weighted Stego (`WS`) variance-weighted predictor, calibrated `HCF-COM`, and `SPAM` 686-D Markov features + `SpamClassifier` (`14-D` train-fitted standardized nearest-centroid prototype).
- **JPEG Transform-Domain Steganalysis (`SOF0` Baseline `.jpg`/`.jpeg`):**
  - Pure-Java JPEG bitstream `SOF0`/`DQT`/`DHT`/`SOS` quantized 8×8 DCT decoder (`JpegDctExtractor`).
  - Quantized AC JSteg PoV (global + prefix), 4×4 cropped calibration (`F5 beta` & `AC L1` divergence), spatial blockiness, and double-JPEG comb periodicity.
- **Known-Cover Forensics (`compare`):** Exact byte/pixel/LSB diffing, `±1` vs `>1` change distribution, PSNR, and 32×32 suspicious region mapping.
- **Forensic Chain-of-Custody (`analyze`, `verify-case`):** Pre-decode bounded validation (`ImageReader`), read-only SHA-256 evidence copying, UUID evidence IDs, hash-chained `audit_log.txt`, deliverable SHA-256 `case_manifest.json`, and self-contained TXT/JSON/HTML + PNG artifacts.
- **Real-World Corpus & Reproducible Benchmarks (`generate-dataset`, `evaluate`, `benchmark`):** Built around real photographs (`Kodak Lossless Suite`, plus adapters for `BOSSBase`, `BOWS2`, `Dresden`, `RAISE`) with clean negative controls and source-grouped zero-leakage splits.

---

## Verified Benchmark Snapshot (Kodak Real Photos + Controls)

| Evaluation Scope | Result (`N = 102` Manifest / Unseen Test Sweep) |
| :--- | :--- |
| **JPEG DCT Domain (`JSteg`, `F5-sim`, Single-Q Clean)** | `100.0%` Accuracy (`TP=12, TN=12, FP=0, FN=0, ROC-AUC = 1.000`) |
| **Sequential LSB (0.02 -> 0.10 bpp unseen Kodak)** | `ROC-AUC = 0.740` (0.02 bpp) -> `0.940` (0.05 bpp) -> `0.960` (0.10 bpp) |
| **Randomized LSB (unseen Kodak, 0.05–0.10 bpp)** | `70%` Rule Recall (`AUC 0.72–0.77`), `100%` `SPAM+ML` Recall at `0.10 bpp` (`AUC = 0.750`) |
| **Medium Payload Spatial (`0.15–0.60 bpp` vs Clean)** | `100.0%` Recall, `86.7%` Specificity (`ROC-AUC = 0.933`) |
| **Blind Tiny Stochastic Boundary (`< 0.01 bpp`)** | Near random (`AUC 0.54–0.59`); deterministically detected with `compare` down to a single bit |
| **Unit & Integration Test Suite** | `32 / 32` passing via `mvn clean package` |

---

## Quick Start

```bash
# 1. Build executable shaded JAR & run all 32 JUnit 5 tests
mvn clean package

# 2. Check runtime, ImageIO codecs, and real photographic dataset status
java -jar target/stegdetect-1.0.0.jar doctor

# 3. Fetch official Kodak Lossless True Color Suite (24 PNGs into data/raw/kodak/)
bash scripts/fetch_datasets.sh

# 4. Run full forensic analysis on a sample image
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_seq.png --full --detailed --case DEMO_SEQ --output results

# 5. Verify forensic case hash chain & deliverable integrity
java -jar target/stegdetect-1.0.0.jar verify-case results/DEMO_SEQ

# 6. Compare suspect image against known clean cover
java -jar target/stegdetect-1.0.0.jar compare examples/demo_clean.png examples/demo_stego_roi.png --output results/cmp_roi

# 7. Run payload-sweep benchmark on real photographs with clean controls
java -jar target/stegdetect-1.0.0.jar benchmark --payload-sweep --output results/benchmark_sweep
```

See [PROJECT_DEMONSTRATION_GUIDE.md](PROJECT_DEMONSTRATION_GUIDE.md) for the complete 10-step live demonstration script and [data/README.md](data/README.md) for dataset licensing and corpus setup.

---

## Project Structure

```text
ISFA/
├── pom.xml                          # Java 21 + Maven shaded JAR build
├── LICENSE                          # Apache License 2.0
├── README.md                        # Quick-start overview (this file)
├── PROJECT_DEMONSTRATION_GUIDE.md   # Complete technical & live demonstration manual
├── scripts/fetch_datasets.sh        # Official Kodak PNG suite downloader
├── examples/                        # Staged 384x384 spatial & JPEG demo fixtures
├── data/                            # Datasets, manifests, source-grouped train/val/test splits
└── src/
    ├── main/java/com/stegdetect/    # 40 source classes (analysis, jpeg, evidence, evaluation, reporting)
    └── test/java/com/stegdetect/    # 32 JUnit 5 tests (StegDetectTest.java)
```

---

## License

Licensed under the [Apache License 2.0](LICENSE).
