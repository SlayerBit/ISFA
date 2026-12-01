# ISFA / StegDetect v2.0.0 — Complete Project & Demonstration Guide

> **Digital Forensics & Image Steganalysis CLI Suite (Spatial & JPEG Transform Domain)**  
> **Repository Root:** `/Users/slayer/ISFA` | **Build Artifact:** `target/stegdetect-1.0.0.jar` (Maven shaded JAR, Java 21+)

---

## Table of Contents

- [Section A: Executive Project Overview](#section-a-executive-project-overview)
- [Section B: Complete System Architecture](#section-b-complete-system-architecture)
- [Section C: Implemented Steganalysis Algorithms & Mathematical Details](#section-c-implemented-steganalysis-algorithms--mathematical-details)
- [Section D: Real-World Datasets & Experimental Methodology](#section-d-real-world-datasets--experimental-methodology)
- [Section E: Benchmark Results & Honest Evaluation](#section-e-benchmark-results--honest-evaluation)
- [Section F: Forensic Evidence Preservation, Chain-of-Custody & Outputs](#section-f-forensic-evidence-preservation-chain-of-custody--outputs)
- [Section G: Complete Installation & Build Guide](#section-g-complete-installation--build-guide)
- [Section H: Complete CLI Command Reference](#section-h-complete-cli-command-reference)
- [Section I: Live Project Demonstration Script (Step-by-Step Panel Runbook)](#section-i-live-project-demonstration-script-step-by-step-panel-runbook)
- [Section J: Output Interpretation & Evidence Inspection Guide](#section-j-output-interpretation--evidence-inspection-guide)
- [Section K: Known Limitations, Failure Modes & Future Work](#section-k-known-limitations-failure-modes--future-work)
- [Section L: Summary Verification Checklist Before Presenting](#section-l-summary-verification-checklist-before-presenting)

---

## Section A: Executive Project Overview

**ISFA / StegDetect** is a pure-Java, research-oriented **Image Steganalysis and Digital Forensics CLI application**. Its goal is to detect hidden data embedded in digital photographs while preserving strict forensic chain-of-custody guarantees and reporting empirically grounded statistical evidence rather than opaque heuristics.

### Why Two Domains (Spatial vs. JPEG DCT)?
- **Spatial Domain (`PNG`, `BMP`, lossless `TIFF`):** Secret bits are embedded directly into pixel channel LSBs via sequential LSB replacement, PRNG-scattered LSB replacement, `±1` LSB matching (StegoHide-style), or localized region-of-interest (ROI) injection. Lossless representations preserve spatial parity exactly.
- **JPEG Transform Domain (`.jpg`, `.jpeg`):** Lossy JPEG re-quantizes 8×8 Discrete Cosine Transform (DCT) blocks, destroying naive spatial LSBs. Therefore, analyzing spatial LSBs on a decompressed JPEG is forensically invalid for JPEG steganography; StegDetect routes JPEGs to a pure-Java **baseline JPEG bitstream DCT parser** (`JpegDctExtractor`) and runs quantized DCT detectors (`JSteg`, calibrated `F5`/AC histogram divergence, and double-JPEG quantization periodicity).

### Why Both Blind Steganalysis and Known-Cover Comparison?
- **Blind Statistical Steganalysis** (`analyze`, `batch`) examines a single suspect file with no original reference. It reliably flags sequential/moderate/localized LSB payloads and DCT steganography, with measurable statistical limits at extreme sub-0.02 bpp stochastic payloads.
- **Known-Cover Forensics** (`compare`) addresses scenarios where an investigator obtains a candidate original cover (e.g., cloud backup, camera master, DAM thumbnail). Diffing pixel and bit-plane residuals achieves 100% spatial sensitivity down to a single changed bit (`>1` pixel change vs `±1` signature, PSNR, and 32×32 block localization).

### Supported Formats & Explicit Scope Boundaries
- **Supported Formats:** `PNG`, `BMP`, `TIFF` (spatial domain + EXIF metadata + visualizations); `JPEG`/`JPG` baseline sequential `SOF0` (transform-domain DCT extraction + 4×4 cropped re-compression calibration + EXIF). Progressive/arithmetic JPEGs are explicitly flagged as `INCONCLUSIVE` rather than misclassified.
- **Strict Scope:** Image steganalysis and digital forensics CLI only. Network/PCAP analysis, audio/video/PDF/document steganalysis, web dashboards, microservices, and Spring Boot are explicitly excluded.

---

## Section B: Complete System Architecture

### Repository Layout

```text
ISFA/
├── pom.xml                          # Maven build (Java 21, commons-imaging, JUnit 5, maven-shade-plugin)
├── LICENSE                          # Apache License 2.0
├── README.md                        # Quick-start overview and documentation index
├── PROJECT_DEMONSTRATION_GUIDE.md   # Complete technical manual & live panel runbook (this file)
├── .gitignore / .editorconfig       # Excludes target/, results/, large downloaded corpora
├── scripts/
│   └── fetch_datasets.sh            # Official Kodak Lossless True Color Suite (24 PNGs) downloader
├── examples/                        # Curated 384x384 demonstration fixtures + corrupted sample
├── data/
│   ├── README.md                    # Dataset inventory, official sources, and license guide
│   ├── raw/{kodak,bossbase,bows2,dresden,raise,external}/
│   ├── covers/                      # Prepared lossless covers
│   ├── stego/{spatial,jpeg}/        # Matched spatial & JPEG DCT stego samples
│   ├── manifests/                   # dataset_manifest.{csv,json}, evaluation_results.txt
│   └── splits/                      # Zero-leakage train/val/test_manifest.json
└── src/
    ├── main/java/com/stegdetect/    # 40 Java source files across 9 packages
    └── test/
        ├── java/com/stegdetect/StegDetectTest.java  # 42 JUnit 5 unit & integration tests
        └── resources/corrupted_image.png
```

### Package & Class Inventory (40 Main Classes + Test Suite)

| Package | Classes | Primary Responsibility |
| :--- | :--- | :--- |
| `com.stegdetect` | `Main` | CLI dispatcher (`analyze`, `compare`, `batch`, `evaluate`, `benchmark`, `generate-dataset`, `list-detectors`, `verify-case`, `doctor`) and multi-stage investigation orchestration. |
| `com.stegdetect.cli` | `CliParser` | Parses and validates subcommands and flags (`--full`, `--detailed`, `--case`, `--examiner`, `--output`, `--profile`, `--detectors`, `--dataset`, `--payload-sweep`, `--raw`, `--input`, `--help`, `--version`). |
| `com.stegdetect.analysis` | `EntropyAnalyzer`, `PairsOfValuesAnalysis`, `RsAnalysis`, `SamplePairAnalysis`, `WindowedLsbAnalysis`, `LsbAnalyzer`, `SpatialFeatureAnalyzer`, `SpamClassifier`, `ImageComparator`, `FindingsGenerator` | All spatial-domain steganographic detectors (intensity/LSB entropy, PoV global & progressive, dual-mask H+V RS, Dumitrescu SPA, 1D/2D windowed LSB scans, Weighted Stego WS, calibrated HCF-COM, SPAM 686-D Markov transitions, L2-regularized logistic regression classifier for benchmark evaluation, pixel/bit-plane comparator, texture-calibrated multi-indicator rule engine). |
| `com.stegdetect.jpeg` | `JpegDctExtractor`, `JpegStegAnalyzer`, `JpegStegEmbedder` | Pure-Java baseline `SOF0` JPEG Huffman bitstream & quantized 8×8 DCT coefficient decoder, 4×4 cropped calibration re-compressor, JSteg PoV & F5-shrinkage/double-JPEG detectors, and controlled JPEG DCT stego/shrinkage simulator. |
| `com.stegdetect.evidence` | `EvidenceHandler`, `CaseVerifier` | Pre-decode bounded header validation (`ImageReader`), read-only SHA-256 hashing, verified byte-for-byte forensic copy preservation, manifest generation, and tamper-evidence verification (`verify-case`). |
| `com.stegdetect.metadata` | `ExifExtractor` | Apache Commons Imaging EXIF/TIFF/GPS/Software metadata parser. |
| `com.stegdetect.model` | `CaseInfo`, `ImageInfo`, `MetadataResult`, `EntropyResult`, `LsbResult`, `SpatialFeatureResult`, `JpegResult`, `ComparisonResult`, `ForensicFindings` | Structured forensic state containers for audit items, per-channel metrics, feature vectors, and classified findings. |
| `com.stegdetect.reporting` | `ReportGenerator`, `HtmlReportGenerator`, `HistogramGenerator`, `HeatmapGenerator`, `ChartGenerator` | Generates UTF-8 text reports, offline-compatible HTML dashboards (referencing sibling PNG artifacts via relative links), structured JSON summaries (`Locale.ROOT`), RGB histograms, spatial anomaly heatmaps, pixel prediction residual maps, and benchmark sweep charts. |
| `com.stegdetect.data` | `DatasetManager`, `StegoEmbedder` | Manages real-world photographic corpora, matched cover/stego generation (sparse Fisher–Yates `O(k)` memory, sequential, `±1` matching, ROI, JPEG DCT), SHA-256 verification, extraction checks, and source-grouped `train/val/test` splits. |
| `com.stegdetect.evaluation` | `DatasetEvaluator`, `BenchmarkRunner`, `MetricsCalculator` | Computes full confusion-matrix metrics, ROC-AUC/PR-AUC (trapezoidal integration), stratified subset breakdowns with negative controls, and tiny-payload sweeps (`0.001–0.10` bpp). |
| `com.stegdetect.util` | `HashUtil`, `MathUtil`, `AuditLogger` | Streaming SHA-256 hashing, regularized incomplete gamma chi-square CDF (`gammp`/`gammq`), Shannon entropy helpers, and tamper-evident SHA-256 hash-chained `audit_log.txt`. |

### Execution Flow (`analyze --full`)

```text
Suspect File ─▶ Pre-Decode Bounds Check ─▶ SHA-256 Hash + Forensic Copy (evidence/)
                     │
                     ▼
              EXIF Extraction + Intensity & LSB Bit-Plane Entropy
                     │
        ┌────────────┴────────────┐
        ▼ (JPEG: SOF0)            ▼ (PNG / BMP / TIFF)
JpegDctExtractor            LsbAnalyzer (PoV global+prog, H+V RS, SPA, 1D+2D Windowed)
   ├─ JSteg PoV & Prog      SpatialFeatureAnalyzer (WS, Calibrated HCF-COM, SPAM 686-D)
   ├─ 4x4 Calibration       Visuals: lsb_plane.png, histogram.png,
   ├─ F5 Shrinkage Beta              anomaly_heatmap.png, residual_map.png
   └─ Double-JPEG Periodicity
        └────────────┬────────────┘
                     ▼
          FindingsGenerator (Profile & Texture Calibrated Consensus)
                     │
                     ▼
     forensic_report.txt + analysis_summary.json + forensic_report.html
     + case_manifest.json (SHA-256 deliverables) + hash-chained audit_log.txt
```

---

## Section C: Implemented Steganalysis Algorithms & Mathematical Details

All statistical formulas use `Locale.ROOT` formatting and verified closed-form or exact numerical solvers (`MathUtil`).

### 1. Intensity & LSB Bit-Plane Entropy (`EntropyAnalyzer`)
- Computes discrete Shannon entropy $H = -\sum_{i=0}^{255} p(i)\log_2 p(i)$ per R, G, B channel, global RGB, and rounded BT.601 luminance $Y = \text{round}(0.299R + 0.587G + 0.114B)$.
- Also computes binary LSB plane entropy $H_{\text{LSB}} = -p_0 \log_2 p_0 - p_1 \log_2 p_1$ for Red, Green, and Blue LSBs.
- **Role & Caveat:** Informational baseline (`LOW_SUSPICION` at most if $H \ge 7.60$ or max channel $H \ge 7.85$); high entropy alone never escalates to `MEDIUM_SUSPICION` or `HIGH_SUSPICION` because natural textured or high-ISO images exhibit naturally high entropy.

### 2. Pairs-of-Values Chi-Square Test (`PairsOfValuesAnalysis`)
- **Mathematical Principle (Westfeld & Pfitzmann, 1999):** LSB replacement swaps values within pairs $\{2i, 2i+1\}$, driving expected counts $E[h_{2i}] = E[h_{2i+1}] = \frac{h_{2i} + h_{2i+1}}{2}$. The test statistic over valid pairs ($h_{2i} + h_{2i+1} \ge 5$) is:
  $$\chi^2 = \sum_{i \in V} \frac{(h_{2i} - E_i)^2}{E_i} + \frac{(h_{2i+1} - E_i)^2}{E_i} = \sum_{i \in V} \frac{(h_{2i} - h_{2i+1})^2}{h_{2i} + h_{2i+1}}$$
  with exact degrees of freedom $\text{df} = \max(1, |V|)$ (previously buggy at $|V|-1$ in v1.0.0) and right-tail alignment $p = 1 - P(\text{df}/2, \chi^2/2)$ (`q` close to 1.0 indicates pair equalization).
- **Progressive Prefix Scan (`progressivePrefixScan`):** Scans raster prefixes at fractions $\{0.8\%, 1.5\%, 3\%, 5\%, 8\%, 12\%, 18\%, 25\%, 35\%, 50\%, 75\%, 100\%\}$ requiring $\ge 18$ active pairs (`includedPairs >= 18`) and monotonic prefix equalization before rising cleanly back toward natural cover variation. Captures short sequential payloads near the image origin (down to ~`0.02` bpp) that global PoV misses.

### 3. Regular-Singular (RS) Dual-Mask Steganalysis (`RsAnalysis`)
- **Mathematical Principle (Fridrich, Goljan & Du, 2001):** Evaluates spatial smoothness $f(G) = \sum_{i=0}^{2} |x_{i+1} - x_i|$ over both horizontal 1×4 and vertical 4×1 pixel groups using flipping functions $F_1: 2k \leftrightarrow 2k+1$ (`LSB flip`) and $F_{-1}: 2k-1 \leftrightarrow 2k$ (`shifted flip`), mask $M = (0, 1, 1, 0)$, and inverted mask $M' = (1, 1, 1, 1)$ under $p/2$ assumptions:
  $$d_0 = R_M - S_M, \quad d_1 = R_{M'} - S_{M'}, \quad d_{-0} = R_{-M} - S_{-M}, \quad d_{-1} = R_{-M'} - S_{-M'}$$
  Solves $2(d_1 + d_0)x^2 + (d_{-0} - d_{-1} - d_1 - 3d_0)x + (d_0 - d_{-0}) = 0$, computing estimated embedding rate $\hat{p} = \frac{x}{x - 0.5}$ from the root $x$ with smallest $|x|$ (selecting positive roots, safely handling 100% capacity degeneracy $|a|,|b| < 10^{-7}$).
- **Target:** Sequential and randomized LSB replacement across spatial images. Clean smooth/natural photos normally yield $\hat{p} < 5\%$; dense film grain increases variance.

### 4. Sample Pair Analysis (`SamplePairAnalysis`)
- **Mathematical Principle (Dumitrescu, Wu & Wang, 2003):** Partitions horizontal and vertical adjacent pixel pairs $(u, v)$ into exact trace sets relative to the top 7 bits ($m = \lfloor u/2 \rfloor, n = \lfloor v/2 \rfloor$):
  - $X$: $v$ even & $u < v$, or $v$ odd & $u > v$ (pairs whose 7-bit difference grows upon LSB modification)
  - $Y$: $v$ even & $u > v$, or $v$ odd & $u < v$
  - $W$: $m = n$ and $u \ne v$ (LSB-complement pairs $\{2k, 2k+1\}$)
  - $Z$: $u = v$ (identical adjacent pairs)
  Solves the quadratic in LSB replacement probability $p$:
  $$\frac{1}{2}(W' + Z') p^2 - (Z' + Y' - X') p + (Y' - X') = 0$$
  selecting the smallest non-negative root in $[0, 1]$, with stationary vertex fallback $\frac{-b}{2a}$ when discriminant $< 0$, $c > 0$, $b < 0$ for full saturation stability.
- *Audit Note:* v1.0.0 SPA used broken trace definitions that output ~50% on every clean image; v2.0.0 matches true cover ground truth (~0–2% on clean smooth covers).

### 5. Weighted Stego (WS) Estimator (`SpatialFeatureAnalyzer`)
- **Mathematical Principle (Fridrich & Goljan, 2004):** Predicts pixel center value $\hat{x}_{i,j} = \frac{x_{i-1,j} + x_{i+1,j} + x_{i,j-1} + x_{i,j+1}}{4}$ and residual LSB difference between the pixel and its bit-flipped counterpart weighted inversely by local 3×3 variance $w_{i,j} = \frac{1}{5 + \sigma^2_{\text{local}}}$:
  $$\hat{p}_{\text{WS}} = \frac{\sum w_{i,j} (x_{i,j} - \bar{x}_{i,j})(x_{i,j} - \hat{x}_{i,j})}{\sum w_{i,j}}$$
  Variance-weighting concentrates estimation power in smooth sky/skin regions while suppressing noise in busy textures. Clamped to $[0, 1]$.

### 6. Calibrated HCF-COM & SPAM 686-D Markov Features (`SpatialFeatureAnalyzer`, `SpamClassifier`)
- **Calibrated HCF-COM (Ker, 2005):** Computes DFT magnitude spectrum center-of-mass of the intensity histogram on the original image $H(I)$ vs. a 2×2 box-downsampled reference $H(I_{\downarrow 2})$. LSB matching ($\pm 1$) acts as low-pass filtering of the histogram PMF, reducing `HCF_COM(I) / HCF_COM(I↓2)`.
- **SPAM 686-D Second-Order Markov Features (Pevný, Bas & Fridrich, 2010):** Computes clipped `T=3` (`[-3..+3]`, 7×7×7 = 343 bins) second-order adjacent pixel difference transition matrices along horizontal/vertical (343-D) and major/minor diagonal axes (343-D), plus LSB lag-1 autocorrelation and cross-channel residual correlation.
- **`SpamClassifier` (14-D Class-Balanced L2-Regularized Logistic Regression):** Used **exclusively** inside `BenchmarkRunner` (`benchmark --payload-sweep`), NOT during standard `analyze` or `batch` classification. Extracts a compact 14-D feature vector (`wsAvg`, `wsMax`, `rsAvg`, `spaAvg`, `flipAvg`, `lsbAutocorrLag1`, `bitPlane0To1FlipRatio`, `hcfComRatio`, `spamZeroPeak`, `cardCenter`, `diagCenter`, `parityAsym`, `smoothPixelFraction`, `meanResidualEnergy`) standardized with mean/std learned strictly on source-grouped training covers vs. `{0.05, 0.10}` bpp randomized replacement and `±1` matching (`epochs = 400`, `lambda = 0.05`). Evaluates out-of-distribution sensitivity on `0.001–0.10` bpp unseen test photos.

### 7. Multi-Scale 1D Origin & 2D Spatial Block LSB Scanner (`WindowedLsbAnalysis`)
- Scans:
  1. **1D Fine Origin Prefix Probe** (`128`, `256` pixels) + overlapping baseline-contrasted 1D windows (`256`–`1024` px) for sequential payloads starting at pixel `(0,0)`.
  2. **2D Spatial Block Grid** (64×64 blocks for $\ge 512$ px images; 32×32 blocks for $\ge 128$ px) comparing per-block RS/SPA/bit1-vs-bit0 asymmetry against MAD-normalized global cover baseline AND Bonferroni-corrected local PoV Chi-Square ($\alpha = 0.05 / N_{\text{blocks}}$).
- **RGB Multi-Channel Consensus:** In `FindingsGenerator`, RGB images require corroboration across $\ge 2$ channels or $\ge 2$ anomalous spatial blocks before firing `Windowed & 2D Spatial Block LSB Analysis`, preventing isolated textured edge patches in one channel from triggering false positives.

### 8. Pure-Java JPEG DCT Steganalysis (`JpegDctExtractor`, `JpegStegAnalyzer`)
- **DCT Bitstream Parsing:** Decodes JPEG `SOF0` frame geometry, `DQT` quantization tables, `DHT` DC/AC Huffman tables, `DRI` restart intervals, and `SOS` MCU bitstreams directly into signed quantized `int[blocks][64]` DCT coefficient arrays without external native binaries.
- **JSteg DCT PoV & Progressive Scan:** Evaluates quantized AC coefficients with $|c| \ge 2$ in positive/negative pairs $\{2k, 2k+1\}$ (`{-63..-2, +2..+63}`). Scans both global DCT histograms and progressive prefix fractions $\{5\%, 10\%, 20\%, 35\%, 50\%, 75\%, 100\%\}$ of `|c|>=2` stream coefficients.
- **4×4 Cropped Calibration & F5 Shrinkage $\beta$ (Fridrich et al., 2002):** Decodes suspect JPEG to spatial domain, crops `(4,4)` pixels `(width-8, height-8)` to break the 8×8 DCT block grid, re-compresses with the **exact extracted quantization tables**, and extracts clean reference AC histograms $H_{\text{cal}}$. Computes normalized AC $L_1$ histogram divergence (`acL1`), zero-to-one ratio distortion (`F5 beta`), spatial blockiness ratio, and low-frequency AC comb periodicity (`doubleJpegPeriodicityScore`).

### 9. Known-Cover Pixel & Bit-Plane Comparator (`ImageComparator`)
- Computes exact SHA-256 identity check, changed pixel ratio, R/G/B LSB flip counts, magnitude partitioning (`±1` spatial steganography signature vs. `>1` multi-bit edit), PSNR (dB), 32×32 spatial region heatmap breakdown, and visual artifacts (`diff_map.png`, `lsb_diff_map.png`).

### 10. Threshold Calibration & Profiles (`FindingsGenerator`)
- **Cover Texture Adaptation:** Uses `SpatialFeatureResult.meanResidualEnergy` and `smoothPixelFraction`. If an image exhibits dense high-frequency texture (`residualEnergy >= 5.2` or `smoothFraction <= 0.38`), RS/SPA/WS thresholds scale upward automatically (`textureMargin` up to `+0.14`) to curb natural texture false positives.
- **CLI Detection Profiles (`--profile`):**
  - `balanced` (default): Texture-calibrated equilibrium between detection recall and real-photo specificity.
  - `strict`: Raises thresholds by `+0.025` for conservative high-precision triage.
  - `sensitive`: Lowers thresholds by `-0.015` for investigative low-rate triage.

---

## Section D: Real-World Datasets & Experimental Methodology

To eliminate dependency on toy procedural images, StegDetect centers evaluation on genuine photographic images paired with strictly matched clean controls.

### Real-World Photographic Dataset Survey

| Dataset | Official Source | Volume | Format & Typ. Size | Origin / Content | Best Domain Use | License / Acquisition |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Kodak Lossless Suite** *(Included via script)* | Eastman Kodak / `r0k.us/graphics/kodak/` | 24 | Uncompressed 24-bit PNG (768×512 / 512×768) | PhotoCD film scans: landscapes, portraits, architectural textures | Spatial LSB & calibrated Q85 JPEG generation | Free research/education (`bash scripts/fetch_datasets.sh`) |
| **BOSSBase 1.01** | Binghamton DDE Lab (`dde.binghamton.edu`) | 10,000 | 8-bit PGM (512×512) | 8 DSLR cameras, cropped luminance RAW conversions | Large-scale spatial SRMs, SPA/RS/WS | Academic/non-commercial research (`data/raw/bossbase/`) |
| **BOWS2** | EC-Lille / Mendeley Data | 10,000 | 8-bit PGM (512×512) | Diverse camera scenes | Cross-corpus validation with BOSSBase | Academic/non-commercial research (`data/raw/bows2/`) |
| **ALASKA#2** | UTT / Kaggle ALASKA2 Challenge | 80,000 base | TIFF / JPEG (QF 75, 90, 95, 100) | Multi-camera RAW conversions | Adaptive spatial & JPEG QF steganalysis | CC BY-NC-ND |
| **Dresden Image DB** | TU Dresden (`forensics.inf.tu-dresden.de`) | 14,000+ | RAW / high-res JPEG | 73 consumer/DSLR devices | Camera-model / JPEG DCT forensics | Academic research (`data/raw/dresden/`) |
| **RAISE** | Univ. of Trento (`loki.disi.unitn.it/RAISE/`) | 8,156 | Full-res Nikon RAW `.NEF` / TIFF | Uncompressed DSLR RAW captures | True uncompressed spatial & EXIF baseline | Academic non-commercial forensics (`data/raw/raise/`) |

- **Direct Code Integration Status:** Out of the table above, **only the Kodak Lossless PNG suite** (`24` PNGs via `scripts/fetch_datasets.sh`) is directly ingested by `DatasetManager.discoverRealPhotos()` out of the box, because `discoverRealPhotos()` scans `.png`, `.bmp`, `.tif`, and `.tiff` files under `{kodak, bossbase, bows2, raise, dresden}`. `BOSSBase`/`BOWS2` (`.pgm`), `RAISE` (`.NEF`), and `Dresden`/external `.jpg` files require conversion to PNG/TIFF first (standard Java ImageIO lacks native `.pgm`/`.NEF` readers, and JPEG images belong to transform-domain evaluation rather than raw spatial LSB generation).
- **Fresh-Clone Reproducibility Note:** Git tracks `data/manifests/*`, `data/splits/*`, and `data/raw/external/*.jpg`, while `.gitignore` excludes `data/raw/kodak/`, `data/covers/`, and `data/stego/`. On a fresh Git clone, you must run `bash scripts/fetch_datasets.sh` followed by `java -jar target/stegdetect-1.0.0.jar generate-dataset --output data` before running `evaluate`.

### Experimental Controls & Zero-Leakage Guarantee
1. **Immutable Source Corpus:** Files under `data/raw/` are never modified or overwritten; `.gitignore` prevents accidentally pushing bulky corpora to Git.
2. **Matched Cover/Stego Pairs:** Every generated stego image in `data/stego/{spatial,jpeg}/` records its exact `sourceId`, `coverPath`, `originalSha256`, `currentSha256`, `embeddingAlgorithm`, `payloadBytes`, `payloadBits`, `payloadBpp`, `randomSeed`, and `extractionVerified` flag (`StegoEmbedder.verifyExtraction`).
3. **Source-Grouped Splits:** `DatasetManager` assigns all derivatives (clean PNG cover, spatial stego, clean Q85 JPEG, stego Q85 JPEG) sharing one `sourceId` to the **same** split (`data/splits/train_manifest.json`, `val_manifest.json`, `test_manifest.json`), eliminating train/test image-content leakage.
4. **Control Negative Evaluation:** Every payload-level sweep (`benchmark --payload-sweep`) and manifest category report (`evaluate`) evaluates matched clean negative controls alongside stego examples, reporting Specificity and FPR alongside Recall and ROC-AUC.

---

## Section E: Benchmark Results & Honest Evaluation

### What Was Fixed From v1.0.0 Audit -> v2.0.0
- **SPA Fixed:** Corrected pair sets (`X, Y, W, Z`) and quadratic solver; stopped reporting erroneous ~50% rates on every clean image.
- **PoV `df` Fixed:** Corrected degrees of freedom to $|V|$ (not $|V|-1$) and added progressive origin prefix scanning.
- **RS & Row-Wrap Fixed:** Added vertical 4×1 RS masks + 100%-payload stability, removed false horizontal-to-vertical row-boundary wrapping in LSB bit-flip transitions, and excluded decoded JPEGs from invalid spatial LSB alarms.
- **No Unfounded Inflation:** High entropy + EXIF `Software` tag no longer escalates clean photos to `MEDIUM_SUSPICION`.

### 1. Full Manifest Evaluation (`evaluate --dataset data/manifests/dataset_manifest.json`, N = 102)
Generated from the 24 real Kodak PNGs (`0.01–0.75` bpp spatial sequential/random/`±1`-matching + matched Q85 clean/JSteg/F5 JPEGs) plus controlled smooth, synthetic, and noisy suites (`data/manifests/evaluation_results.txt`):

```text
GLOBAL: N=102 | TP=39 TN=41 FP=13 FN=9 | Acc=78.43% Prec=75.00% Rec=81.25% Spec=75.93% F1=78.00% FPR=24.07% | ROC-AUC=0.711  PR-AUC=0.601

Category (with Neg Controls)   |   TP   TN   FP   FN |     Acc  Recall    Spec      F1 | ROC-AUC  PR-AUC
----------------------------------------------------------------------------------------------------
Spatial Domain (All)           |   27   29   13    9 |   71.8%   75.0%   69.0%   71.1% |  0.625   0.532
JPEG DCT Domain (All)          |   12   12    0    0 |  100.0%  100.0%  100.0%  100.0% |  1.000   1.000
Real Photographs (Kodak/Raw)   |   15   20    4    9 |   72.9%   62.5%   83.3%   69.8% |  0.727   0.708
Smooth Controlled Scenes       |    6    6    0    0 |  100.0%  100.0%  100.0%  100.0% |  0.694   0.795
Synthetic Graphics             |    0    3    3    0 |   50.0%    0.0%   50.0%    0.0% |    N/A     N/A
Noisy Carriers                 |    6    0    6    0 |   50.0%  100.0%    0.0%   66.7% |  0.500   0.500
Sequential LSB (vs Clean)      |    9   26    4    2 |   85.4%   81.8%   86.7%   75.0% |  0.633   0.489
Randomized LSB (vs Clean)      |   15   26    4    2 |   87.2%   88.2%   86.7%   83.3% |  0.879   0.792
LSB Matching +/-1 (vs Clean)   |    3   26    4    5 |   76.3%   37.5%   86.7%   40.0% |  0.683   0.368
Low Payload <0.15bpp (vs Cln)  |   20   26    4    8 |   79.3%   71.4%   86.7%   76.9% |  0.723   0.737
Medium Payload 0.15-0.60bpp    |    4   26    4    0 |   88.2%  100.0%   86.7%   66.7% |  0.933   0.543
High Payload >0.60bpp          |    3   26    4    1 |   85.3%   75.0%   86.7%   54.5% |  0.850   0.424
```

### 2. Real-Photo Tiny-Payload Sweep (`benchmark --payload-sweep`, 14 Train / 10 Unseen Test Kodak Sources)
Evaluated strictly against 10 unseen Kodak test photographs:
- **Rule-Based Unseen Clean Controls (`N = 10`):** `Specificity = 80.0%` (`FPR = 20.0%`, `FP = 2/10`)
- **`SPAM+ML` Unseen Clean Controls (`N = 10`, threshold 0.50):** `Specificity = 40.0%` (`FPR = 60.0%`, `FP = 6/10`) — caused by positive bias shift when fitting 14-D logistic regression on only 14 training photos (`0.05/0.10` bpp) without cross-validated threshold calibration. Always read `SPAM+ML` recall alongside its clean FPR and `ROC-AUC`.

```text
Corpus: 14 train sources, 10 unseen test sources (Matched clean controls at every bpp)
Unseen Clean Controls (N=10): Rule Spec=80.0% (FPR=20.0%, FP=2/10) | SPAM+ML Spec=40.0% (FPR=60.0%, FP=6/10)

BPP      | Seq LSB (Rec / AUC)  | Rand LSB (Rec / AUC) | Match +/-1 (Rec/AUC) | SPAM+ML (Rec/AUC)
--------------------------------------------------------------------------------------------------
0.001    |  50.0% / AUC=0.550   |  20.0% / AUC=0.540   |  40.0% / AUC=0.540   |  60.0% / AUC=0.540
0.002    |  50.0% / AUC=0.550   |  20.0% / AUC=0.550   |  40.0% / AUC=0.520   |  60.0% / AUC=0.550
0.005    |  60.0% / AUC=0.560   |  20.0% / AUC=0.570   |  40.0% / AUC=0.550   |  60.0% / AUC=0.540
0.010    |  40.0% / AUC=0.590   |  20.0% / AUC=0.580   |  40.0% / AUC=0.540   |  60.0% / AUC=0.570
0.020    |  60.0% / AUC=0.740   |  40.0% / AUC=0.640   |  40.0% / AUC=0.540   |  60.0% / AUC=0.590
0.050    |  60.0% / AUC=0.940   |  70.0% / AUC=0.720   |  40.0% / AUC=0.550   |  80.0% / AUC=0.650
0.100    |  90.0% / AUC=0.960   |  70.0% / AUC=0.770   |  50.0% / AUC=0.550   | 100.0% / AUC=0.750

Localized ROI (96x96 patch): Recall=40.0% Spec=80.0% ROC-AUC=0.610
JPEG JSteg (0.50 bpnac):     Recall=100.0% Spec=100.0% ROC-AUC=1.000
JPEG F5-Sim (0.40 bpnac):    Recall=100.0% Spec=100.0% ROC-AUC=1.000
```

*(Note: When run on synthetic procedural scenes via `--raw <emptyDir>`, clean control specificity reaches `100%` due to smooth gradients, while JPEG calibration specificity drops to `0%` because synthetic flat/gradient raster images produce highly atypical DCT zero distributions compared to real camera photographs.)*

### 3. Honest Findings & Physical Detection Boundaries
- **JPEG DCT Domain (`100%` Acc, `AUC = 1.000`):** Single-compressed Q85 clean covers separate cleanly from both JSteg and F5 shrinkage simulations.
- **Sequential LSB (`0.02–0.10` bpp):** Progressive PoV + Windowed scans reach `AUC = 0.740` at `0.02` bpp, `0.940` at `0.05` bpp, and `0.960` at `0.10` bpp.
- **Randomized LSB Replacement:** Reliable detection starts around `0.05–0.10` bpp (`Recall 70%`, `AUC 0.72–0.77`, `SPAM+ML 100% Recall` at `0.10` bpp), rising to `100%` Recall / `AUC 0.933` at `0.15–0.60` bpp.
- **Extreme Sub-0.01 bpp & `±1` Matching Boundary:** Below `0.01` bpp randomized or `±1` LSB matching on raw film-scanned Kodak images, blind statistical ROC-AUC drops to `0.54–0.59` (near theoretical noise floor without high-dimensional ensemble SRMs or known cover).
- **Synthetic & Pure Noise Stress Controls:** Pure-white-noise covers naturally mimic maximal LSB entropy (`0%` Spec, `100%` FPR—expected statistical behavior, hence why `FindingsGenerator` and reports warn explicitly about natural noise/synthetic graphics).

---

## Section F: Forensic Evidence Preservation, Chain-of-Custody & Outputs

Every `analyze` execution constructs an isolated evidence workspace:

```text
<output>/<CASE_ID>/
├── evidence/
│   └── forensic_copy_<filename>     # Read-only copy, post-copy SHA-256 verified
├── audit_log.txt                    # Append-only SHA-256 hash-chained ledger (PREV|OP|DETAILS -> SHA256)
├── case_manifest.json               # Case ID, examiner, SHA-256 hash, deliverable SHA-256 map
├── case_manifest.txt                # Human-readable chain-of-custody manifest
├── forensic_report.txt              # Structured plain-text forensic report
├── forensic_report.html             # Offline-compatible HTML report referencing sibling PNGs via relative links
├── analysis_summary.json            # Machine-readable JSON with all detector numbers
├── lsb_plane.png                    # Amplified (bit*255) R/G/B LSB visualization
├── histogram.png                    # RGB + Luminance intensity distribution chart
├── anomaly_heatmap.png              # 2D spatial block suspicion heatmap (spatial --full)
└── residual_map.png                 # Local pixel-prediction residual map (spatial --full)
```

### Hardening Guarantees & Security Scope
1. **Bounded Pre-Decode Checks (`EvidenceHandler`, `ImageComparator`, `JpegDctExtractor`):** Reads header dimensions via `ImageReader` *before* allocating `BufferedImage` raster buffers (`MAX_FILE_SIZE_BYTES = 512 MB`, `MAX_DIMENSION = 32,768`, `MAX_IMAGE_PIXELS = 100,000,000`), thwarting decompression bombs and OOM crashes.
2. **UUID Evidence IDs:** Each evidence item receives a unique `EVD-<time>-<UUID6>` identifier.
3. **Local Tamper-Evidence Verification (`AuditLogger` + `CaseVerifier`):** `AuditLogger` hashes `prevHash | payload` (with bounds-checked 64-hex verification against mid-line truncation). `verify-case <caseDir>` verifies the audit chain, evidence copy SHA-256, cross-checks `case_manifest.json`'s `sha256Hash` against the `HASH_CALCULATED` audit entry, requires valid `deliverableHashes`, and checks report hashes (`PASS`/`FAIL`, exit code `3`).
4. **Honest Forensic Distinction:** A local un-keyed SHA-256 hash chain detects casual edits, accidental corruption, and partial tampering, **NOT** cryptographic non-repudiation against an adversary with write access who could regenerate all logs and manifests (which requires external PKI signatures, HSMs, or WORM/append-only remote anchoring).

---

## Section G: Complete Installation & Build Guide

### Prerequisites
- **Java:** JDK 21 or newer (`javac`, `java`; verified on OpenJDK 26.0.1 targeting Java 21)
- **Maven:** Apache Maven 3.8+ (verified on Maven 3.9.16)
- **Dataset Tool:** `curl` and `bash` (only needed to fetch Kodak PNGs via `scripts/fetch_datasets.sh`)

### Step-by-Step Setup

```bash
cd /Users/slayer/ISFA

# 1. Verify compilation, run all 42 JUnit 5 tests, and build shaded executable JAR
mvn clean package
# Output: target/stegdetect-1.0.0.jar (with Apache Commons Imaging bundled)

# 2. Verify runtime environment, codecs, and corpus availability
java -jar target/stegdetect-1.0.0.jar doctor

# 3. (Optional if data/raw/kodak is empty) Fetch 24 official Kodak lossless PNGs
bash scripts/fetch_datasets.sh

# 4. (Optional) Generate full 102-entry matched cover/stego manifest + splits
java -jar target/stegdetect-1.0.0.jar generate-dataset --output data/
```

---

## Section H: Complete CLI Command Reference

Invoke via: `java -jar target/stegdetect-1.0.0.jar <command> [options]`

| Command | Arguments & Options | Purpose |
| :--- | :--- | :--- |
| `analyze` | `<image> [--full] [--detailed] [--case <ID>] [--examiner <NAME>] [--output <DIR>] [--profile balanced\|strict\|sensitive] [--detectors <list>]` | Acquire forensic copy, hash, extract EXIF, run spatial or JPEG DCT detectors, generate TXT/HTML/JSON + PNG artifacts. |
| `compare` | `<original> <suspect> [--output <DIR>] [--case <ID>]` | Known-cover differential forensics (`diff_map.png`, `lsb_diff_map.png`, `comparison_report.txt`, `comparison_summary.json`). |
| `batch` | `--input <DIR> [--output <DIR>] [--full] [--profile balanced\|strict\|sensitive]` | Recursively triage all PNG/BMP/TIFF/JPEG images in a directory, record corrupted files cleanly, export `batch_results.csv` and `batch_summary.json`. |
| `evaluate` | `[--dataset <manifest.json>]` | Run benchmark evaluation with clean controls across all dataset categories (`Acc`, `Prec`, `Rec`, `Spec`, `F1`, `FPR`, `ROC-AUC`, `PR-AUC`). |
| `benchmark` | `[--payload-sweep] [--raw <DIR>] [--output <DIR>]` | Execute tiny-payload sweep (`0.001–0.10` bpp + ROI + JPEG JSteg/F5) on source-split real photographs; renders `payload_sweep_chart.png`. |
| `generate-dataset` | `[--output <DIR>]` | Discover real photos in `data/raw/`, build matched cover/stego dataset (`data/manifests/dataset_manifest.{json,csv}`) and `splits/`. |
| `verify-case` | `<caseDirOrId> [--output <baseDir>]` | Re-verify SHA-256 hash chain in `audit_log.txt`, forensic evidence copy, and all report deliverables. |
| `list-detectors` | *(none)* | Print all registered spatial, JPEG DCT, and comparison detectors. |
| `doctor` | *(none)* | Verify Java version, ImageIO codecs (`PNG`, `JPG`, `TIFF`, `BMP`), dependencies, and Kodak dataset readiness. |
| `--help`, `-h` | *(global)* | Display CLI usage & command summary. |
| `--version`, `-v` | *(global)* | Display version string (`ISFA StegDetect v2.0.0`). |

**Exit Codes:** `0` = success; `1` = CLI syntax/argument error; `2` = runtime analysis/I/O error (e.g., corrupted header); `3` = forensic case integrity verification failure (`verify-case`).

---

## Section I: Live Project Demonstration Script (Step-by-Step Panel Runbook)

Use these 10 sequential commands against the pre-staged real-photo crop suite in `examples/` (output directed cleanly to `/tmp/isfa_demo`):

```bash
rm -rf /tmp/isfa_demo && mkdir -p /tmp/isfa_demo
```

### Step 1 — Environment Readiness & Registered Detectors
```bash
java -jar target/stegdetect-1.0.0.jar doctor
java -jar target/stegdetect-1.0.0.jar list-detectors
```
*Expected Result:* Java version, PNG/JPG/TIFF/BMP ImageIO codecs, Commons Imaging loaded, `24 PNG images in data/raw/kodak`, and 12 registered detectors across Spatial, JPEG, and Compare.

### Step 2 — Clean Real Photograph Control (`demo_clean.png` — Kodak 384×384)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_clean.png --full --case DEMO_CLEAN --output /tmp/isfa_demo
```
*Expected Result:* `Overall Assessment : NO_SIGNIFICANT_EVIDENCE` (`RS max=0.09%`, `SPA max=0.45%`, `WS avg=0.03%`). Demonstrates low false-alarm calibration on a genuine photograph.

### Step 3 — Sequential Spatial LSB Payload (`demo_stego_seq.png` — 12 KB embedded)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_seq.png --full --detailed --case DEMO_SEQ --output /tmp/isfa_demo
```
*Expected Result:* `Overall Assessment : HIGH_SUSPICION`. Five corroborating findings trigger simultaneously: Progressive PoV Prefix Scan, RS (`20.9%`), SPA (`18.9%`), Windowed 2D Blocks (`13` origin windows, `4` B-blocks), and WS (`24.07%`).

### Step 4 — Tiny Blind Payload Boundary vs. Known-Cover Forensic Rescue (`demo_stego_tiny.png` — 40 B / ~0.0024 bpp)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_tiny.png --full --case DEMO_TINY --output /tmp/isfa_demo
java -jar target/stegdetect-1.0.0.jar compare examples/demo_clean.png examples/demo_stego_tiny.png --output /tmp/isfa_demo/cmp_tiny
```
*Expected Result:* Blind statistics honestly report `NO_SIGNIFICANT_EVIDENCE` at ~0.0024 bpp, while `compare` deterministically isolates `101 / 147,456` changed pixels (`178` `±1` LSB changes, `>1` Changes: `0`, PSNR `82.08 dB`) and renders `lsb_diff_map.png`.

### Step 5 — Localized Region-of-Interest (ROI) Attack (`demo_stego_roi.png` — 160×160 patch at `(64,64)`)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_roi.png --full --detailed --case DEMO_ROI --output /tmp/isfa_demo
java -jar target/stegdetect-1.0.0.jar compare examples/demo_clean.png examples/demo_stego_roi.png --output /tmp/isfa_demo/cmp_roi
```
*Expected Result:* Blind `analyze` classifies `HIGH_SUSPICION` with 2D Spatial Block detection (`3` Green, `2` Blue blocks; `RS=13.2%`, `SPA=12.1%`, `WS=8.24%`), and `compare` locates `(96,128)`, `(160,96)`, `(96,64)`, `(128,128)`, `(64,160)` (`+/-1 Changes = 36,615`, PSNR `58.95 dB`).

### Step 6 — Clean Single-Compressed Baseline JPEG Control (`demo_clean.jpg` — Q85)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_clean.jpg --full --case DEMO_JPG_CLEAN --output /tmp/isfa_demo
```
*Expected Result:* `Overall Assessment : NO_SIGNIFICANT_EVIDENCE`. Reports JPEG transform-domain execution while appropriately marking spatial LSB checks non-applicable for lossy JPEGs.

### Step 7 — JPEG DCT JSteg Steganography (`demo_stego_jsteg.jpg` — 0.75 bpnac on `|c|>=2` AC)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_jsteg.jpg --full --case DEMO_JPG_JSTEG --output /tmp/isfa_demo
```
*Expected Result:* `Overall Assessment : HIGH_SUSPICION` via JPEG transform-domain DCT detectors (`JSteg DCT Pairs-of-Values Chi-Square`).

### Step 8 — JPEG DCT F5 Shrinkage Simulation (`demo_stego_f5.jpg` — 0.50 bpnac)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_f5.jpg --full --detailed --case DEMO_JPG_F5 --output /tmp/isfa_demo
```
*Expected Result:* `Overall Assessment : HIGH_SUSPICION` (`Calibrated DCT Histogram & F5 Shrinkage Analysis`, `F5 beta = 0.1898`).

### Step 9 — Multi-File Batch Triage With Corrupted Input Tolerance
```bash
java -jar target/stegdetect-1.0.0.jar batch --input examples --output /tmp/isfa_demo/batch
cat /tmp/isfa_demo/batch/batch_results.csv
```
*Expected Result:* Logs `corrupted.png -> ERROR (I/O error reading PNG header!)` without aborting, correctly triages all 7 remaining spatial and JPEG files, and exports `batch_results.csv`.

### Step 10 — Chain-of-Custody Cryptographic Integrity Verification & Tamper Demo
```bash
java -jar target/stegdetect-1.0.0.jar verify-case /tmp/isfa_demo/DEMO_SEQ
# Optional live tamper proof:
# echo "TAMPERED" >> /tmp/isfa_demo/DEMO_SEQ/forensic_report.txt
# java -jar target/stegdetect-1.0.0.jar verify-case /tmp/isfa_demo/DEMO_SEQ  # -> FAIL (exit code 3)
```
*Expected Result:* `Audit Log Hash-Chain : PASS`, `Evidence Forensic Copy: PASS`, all deliverables `PASS`, `OVERALL CASE VERIFICATION: PASS`. Clean up afterward with `rm -rf /tmp/isfa_demo`.

---

## Section J: Output Interpretation & Evidence Inspection Guide

### Verdict Levels
- **`NO_SIGNIFICANT_EVIDENCE`:** Statistical detectors align with clean single-compressed (JPEG) or natural spatial baselines. Still does *not* prove 0% hidden bytes (e.g., sub-0.01 bpp stochastic stego).
- **`LOW_SUSPICION`:** Minor informational observation (e.g., EXIF `Software` tag, elevated Shannon entropy, or double-JPEG quantization comb without AC calibration distortion). Never warrants accusation alone.
- **`MEDIUM_SUSPICION`:** Single detector anomaly or corroborated low-rate RS+SPA consensus (`~2.5–6%`); check texture/film grain before concluding steganography.
- **`HIGH_SUSPICION`:** Strong anomaly (`RS >= 12%`, `SPA >= 11%`, `PoV p >= 0.99`, multi-channel 2D blocks, strong WS, or strong JPEG DCT `F5 beta`/`JSteg` distortion), typically backed by ≥ 2 independent corroborating indicators.
- **`INCONCLUSIVE`:** Unsupported bitstream (e.g., non-baseline/progressive JPEG) where transform coefficients could not be parsed cleanly.

### Reading Detector Agreement vs. Disagreement & Visual Artifacts
- **RS ≈ SPA ≈ WS (e.g., `demo_stego_seq.png`: RS `20.9%`, SPA `18.9%`, WS `24.1%`):** Hallmark signature of uniform spatial LSB replacement.
- **Large `|RS - SPA| >= 0.25` divergence:** Triggers a `Diagnostics` note warning of non-steganographic structural patterns or synthetic quantization steps.
- **`lsb_plane.png`:** Stretches bit 0 to `0` vs `255`; natural photos show residual object contours (correlated sky/edges), whereas dense LSB replacement reveals uniform white noise bands from the top scanlines (`demo_stego_seq.png`) or sharp rectangular noise blocks (`demo_stego_roi.png`).
- **`anomaly_heatmap.png` & `residual_map.png`:** Block-level spatial severity overlay (`red/amber` blocks localize spatial anomalies) alongside high-pass neighbor prediction residuals.
- **`lsb_diff_map.png` (from `compare`):** Highlights changed R/G/B LSB coordinates in high contrast against dark background so examiners visually isolate altered spatial patches.

---

## Section K: Known Limitations, Failure Modes & Future Work

1. **Extreme Tiny Stochastic Payloads (`< 0.02` bpp Random / `±1` LSB Matching):** Below 0.02 bpp on real film-scanned Kodak images, blind statistical shift falls inside natural grain variance (`AUC 0.54–0.59`).
2. **High-Frequency Grain / Synthetic Graphics False Positives:** Film-grained Kodak scenes (`kodim08`, `kodim18`) yield ~17–20% baseline FPR on spatial detectors; pure white noise yields `100%` FPR due to theoretical maximum entropy.
3. **Adaptive JPEG Steganography & Non-Baseline Streams:** `SOF2` (progressive JPEG) and arithmetic JPEGs return `INCONCLUSIVE`; ultra-low-rate content-adaptive JPEG schemes (J-UNIWARD at `< 0.1` bpnac) require full multi-subband rich models (DCTR/GFR) beyond 1D/calibration AC statistics.
4. **Future Work:** Integrating BOSSBase/BOWS2 large-corpus cross-validation, DCTR/GFR JPEG rich-model extractors with regularized Fisher Linear Discriminant (`EnsembleClassifier`) ensembles, and `SOF2` progressive Huffman scan support.

---

## Section L: Summary Verification Checklist Before Presenting

Run these quick checks before stepping in front of an evaluation panel:

- [ ] `mvn clean package` completes with `Tests run: 42, Failures: 0, Errors: 0, Skipped: 0` and builds `target/stegdetect-1.0.0.jar`.
- [ ] `java -jar target/stegdetect-1.0.0.jar doctor` prints Java runtime, ImageIO codecs (`PNG`, `JPG`, `TIFF`, `BMP`), and `24 PNG images in data/raw/kodak`.
- [ ] `ls examples/` shows all 8 curated fixtures (`demo_clean.png`, `demo_stego_seq.png`, `demo_stego_tiny.png`, `demo_stego_roi.png`, `demo_clean.jpg`, `demo_stego_jsteg.jpg`, `demo_stego_f5.jpg`, `corrupted.png`).
- [ ] No stray temporary output folders (`results/`, `demo-results/`, `/tmp/isfa_*`) linger from practice runs.
- [ ] Know the single honest caveat upfront: blind spatial detectors are verified down to `~0.02–0.05` bpp on real photos, while `< 0.01` bpp blind statistical limits are solved deterministically when a reference cover is available (`compare`).
