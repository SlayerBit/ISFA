# ISFA / StegDetect — Academic Evaluation Panel Preparation Guide

> Strictly grounded in the audited `SlayerBit/ISFA` Java 21 codebase (`40` main classes, `42` JUnit 5 tests). Every formula, class path, workflow, metric, and limitation described below reflects verified source code and measured execution output.

---

## A. Project Overview

**ISFA (Image Steganalysis & Forensic Analyzer)** is a pure-Java 21 CLI digital forensics tool built to **detect concealed payloads in raster images (`PNG`, `BMP`, lossless `TIFF`) and baseline `SOF0`/`SOF1` JPEGs**, compare suspect files against candidate reference covers, and preserve forensic evidence using verified hashing and tamper-evident audit logs.

- **What Problem It Solves:** Standard antivirus/EDR tools inspect executables and network signatures; they cannot tell whether a harmless-looking `.png` or `.jpg` carries covert C2 instructions, exfiltrated secrets, or contraband in imperceptible least-significant bits (LSBs) or quantized DCT coefficients.
- **Why It Is Technically Meaningful:** Unlike toy LSB string extractors (which only decode known fixed tools), ISFA implements multi-domain **statistical blind steganalysis** (Chi-Square PoV, progressive prefix PoV, dual-mask RS, Dumitrescu SPA, Weighted Stego, 2D block anomaly scans, HCF-COM, SPAM 686-D, and direct JPEG Huffman/DCT parsing) paired with honest real-photo benchmarking (`Kodak` corpus) and strict negative controls.

---

## B. Fundamental Concepts (With Numerical Examples)

1. **Cryptography vs. Steganography:** Cryptography scrambles message *content* (looks like random ciphertext, alerting any observer that encryption is occurring); steganography hides the very *existence* of communication inside an innocent cover object (image, audio, video). In forensics, adversaries often combine both (AES-encrypt first, then embed the uniform ciphertext bits into an image).
2. **Cover Image vs. Stego Image:** The **cover** ($I_C$) is the original unmodified carrier photograph. Embedding payload $M$ produces the **stego image** ($I_S$). If $I_C$ is unavailable, analysis is **blind steganalysis**; if $I_C$ is recovered, analysis is **known-cover comparison**.
3. **Spatial Domain vs. Transform Domain:**
   - *Spatial Domain (`PNG`, `BMP`, `TIFF`):* Stores literal pixel intensities $(R,G,B) \in [0,255]^3$. Changing pixel luminance `142` (`10001110₂`) to `143` (`10001111₂`) alters brightness by $1/255$ ($0.39\%$), invisible to human vision (`PSNR > 50 dB`), yet readable bit-for-bit on decoding.
   - *Transform Domain (`JPEG`):* Converts 8×8 pixel blocks to frequency space via 2D DCT, divides by quantization table $Q(u,v)$, and entropy-encodes integer coefficients. Any lossy re-quantization destroys spatial pixel LSBs—so JPEG steganography embeds into **quantized DCT AC coefficients** instead.
4. **LSB Replacement vs. LSB Matching (`±1`):**
   - *LSB Replacement:* Forces `(x & 1) = bit` (`setLsb`). Value `4` can become `5`, and `5` can become `4`, but `4` *never* becomes `3`. Thus `{2k, 2k+1}` histogram counts equalize into flat staircases—detectable by PoV Chi-Square and RS/SPA parity asymmetries.
   - *LSB Matching (`±1` Matching):* When `(x & 1) != bit`, adds `+1` or `-1` randomly (clamped at `[0,255]`, `StegoEmbedder.matchLsb`). `4` can become either `3` or `5`, preserving `{2k, 2k+1}` differences and completely defeating PoV/RS/SPA—requiring **HCF-COM / SPAM Markov** smoothness features.
5. **Blind Steganalysis vs. Known-Cover Comparison:**
   - Blind statistics detect distributional disturbances when payload size exceeds the image's natural noise floor ($\approx 0.02\text{–}0.05$ bpp in ISFA on real photographs).
   - Known-cover (`compare`) subtracts $I_S - I_C$ pixel-by-pixel, detecting down to **1 single flipped bit** (`PSNR = 82.08 dB` on our `40 B` tiny fixture where blind stats saw `NO_SIGNIFICANT_EVIDENCE`).
6. **False Positives (FP) vs. False Negatives (FN):**
   - `FP` = flagging a clean image as stego (high-ISO grain or synthetic edges look noisy to statistical models).
   - `FN` = missing an actual stego carrier (tiny sub-0.01 bpp payload or `±1` matching hidden inside heavy texture).
7. **Payload Capacity & Bits Per Pixel (`bpp`):**
   - A `768 × 512` RGB Kodak PNG has $393{,}216$ pixels and $393{,}216 \times 3 = 1{,}179{,}648$ RGB LSB slots ($\approx 147.4\text{ KB}$ max spatial LSB capacity).
   - In `DatasetManager` and `BenchmarkRunner`, `payloadBpp = totalBits / (width * height)` (`bits per RGB pixel`, range `[0, 3.0]`; e.g., `3,928 bits / 393,216 px ≈ 0.010 bpp`, equivalent to `0.0033` bits per channel sample `bpc`).

---

## C. Complete Architecture (`analyze --full`)

```mermaid
flowchart TD
    A["CLI Entry: Main.java + CliParser.java"] --> B{"Command Dispatch"}
    B -- "analyze" --> C["EvidenceHandler.identifyImage() (ImageReader pre-decode bounds check)"]
    C --> D["HashUtil.computeSha256() + preserveEvidence() (forensic_copy_*)"]
    D --> E["ExifExtractor.extract() (Commons Imaging) + EntropyAnalyzer.analyze()"]
    E --> F{"Format Check (JPEG?)"}
    F -- "Yes (.jpg/.jpeg)" --> G["JpegStegAnalyzer -> JpegDctExtractor (SOF0 Huffman/DCT + 4x4 Recompress Calibration)"]
    F -- "No (PNG/BMP/TIFF)" --> H["LsbAnalyzer (PoV Global+Prog, H+V RS, SPA, 1D/2D Windowed)"]
    H --> I["SpatialFeatureAnalyzer (WS, HCF-COM, SPAM 686-D, Residuals) + HeatmapGenerator"]
    G --> J["FindingsGenerator (Texture & Profile Calibrated Consensus)"]
    I --> J
    J --> K["ReportGenerator + HtmlReportGenerator (TXT, JSON, HTML, PNG Visuals)"]
    K --> L["EvidenceHandler.writeCaseManifest() + AuditLogger SHA-256 Chain"]
    B -- "verify-case" --> M["CaseVerifier (Audit Chain + Forensic Copy + Manifest Cross-Check + Deliverable Hashes)"]
    B -- "compare" --> N["ImageComparator (Bounds Check + Pixel/LSB Deltas + PSNR + Regions)"]
    B -- "benchmark" --> O["BenchmarkRunner (Kodak Splits + SpamClassifier L2 LogReg Sweep)"]
```

---

## D. Algorithms & JPEG DCT Internals

### Spatial-Domain Detectors

| Detector (`Class`) | What It Measures & Math | Detects | Misses / Limitations |
| :--- | :--- | :--- | :--- |
| **Shannon & LSB Entropy** (`EntropyAnalyzer`) | $H = -\sum p(i)\log_2 p(i)$ on gray/R/G/B + binary $H_{\text{LSB}}$. | Uniform noise / high-rate encrypted streams (`>= 7.60` info-only `LOW_SUSPICION`). | Never proves stego; low payloads barely move global $H$; textured photos naturally have high $H$. |
| **Pairs-of-Values PoV** (`PairsOfValuesAnalysis`) | $\chi^2 = \sum_{n_i \ge 5} \frac{(h_{2i}-h_{2i+1})^2}{h_{2i}+h_{2i+1}}$, $\text{df} = |V|$. Progressive prefix scan over `0.8%–100%` raster prefixes. | Sequential LSB replacement & ~100% random replacement. | Completely blind to `±1` LSB matching (`matchLsb`) and scattered `< 20%` random replacement. |
| **RS Steganalysis** (`RsAnalysis`) | 1×4 H + 4×1 V smoothness $f(G)$ under masks $M=[0,1,1,0], -M$ on $G$ and inverted $G'$; solves Fridrich quadratic for $\hat{p} = x / (x - 0.5)$. | Sequential & randomized LSB replacement ($\ge 0.05$ bpp). | Degraded on heavy film grain, pure white noise, synthetic charts, and `±1` matching. |
| **Sample Pair Analysis** (`SamplePairAnalysis`) | Trace multisets $(X, Y, W, Z)$ on adjacent H/V pairs $(u,v)$; solves $0.5(W'+Z')p^2 - (Z'+Y'-X')p + (Y'-X') = 0$. | Sequential & randomized LSB replacement; ~0% clean baseline on smooth photos. | Assumes natural smoothness $E[X]=E[Y]$; fails on `±1` matching & synthetic step edges. |
| **Weighted Stego (WS)** (`SpatialFeatureAnalyzer`) | Variance-weighted residual estimator $w_{i,j} = (5+\sigma^2)^{-1}$, $\hat{p}_{\text{WS}} = \frac{\sum w(x-\bar{x})(x-\hat{x})}{\sum w}$. | Low-to-moderate spatial LSB replacement in photographic sky/skin regions. | Sensitive to highlight clipping (`254/255`) or heavy noise; elevated threshold (`11.5%`) when `smooth <= 38%`. |
| **Windowed & 2D Spatial Block Scan** (`WindowedLsbAnalysis`) | Origin 128/256 px probe + 1D windows + 32×32/64×64 blocks using Bonferroni PoV & MAD outlier filtering (vs `bit1Flip`). | Localized ROI embedding & short origin sequential embedding. | Single tiny pixels spread thinly across multiple 32×32 tiles (`< 10%` local density). Requires $\ge 2$ RGB channels/blocks. |
| **Calibrated HCF-COM & SPAM 686-D** (`SpatialFeatureAnalyzer`, `SpamClassifier`) | DFT center-of-mass ratio `HCF(I)/HCF(I↓2)`; 2nd-order clipped `T=3` difference Markov (`343` H/V + `343` diag); pooled into 14-D features for L2 LogReg in `BenchmarkRunner`. | `±1` LSB matching & low-rate transitions (`AUC 0.75` at `0.10` bpp in sweep). | **Important:** SPAM 686-D & `SpamClassifier` are **not** used in standard `analyze` verdicts—only `WS` & `SPAM_P0` metric reporting + `BenchmarkRunner`. |
| **Known-Cover Diff** (`ImageComparator`) | Byte SHA-256, RGB LSB XOR counts, `±1` vs `>1`, MAE, PSNR, 32×32 ranked tiles. | Any spatial/format edit down to **1 bit**. | Requires original unmodified cover file with matching dimensions. |

### JPEG Transform-Domain Internals (`JpegDctExtractor`, `JpegStegAnalyzer`, `JpegStegEmbedder`)
1. **Pure-Java Bitstream Decoding (`JpegDctExtractor`):** Scans `0xFFD8` (SOI), extracts `0xDB` (DQT quantization matrices in zigzag order), parses `0xC0`/`0xC1` (`SOF0` Baseline / `SOF1` Extended Sequential frame sizes & subsampling `hSample, vSample`), builds canonical `0xC4` (DHT) Huffman prefix tables (`minCode`, `maxCode`, `valPtr`), handles `0xDD` (DRI restart intervals) and byte-stuffing (`0xFF 0x00 -> 0xFF`), and decodes differential DC + run-length AC tokens directly into `int[blocks][64]`. Unsupported streams (`SOF2` progressive, `SOF3` lossless, `SOF9..11` arithmetic, `segLen < 2`) cleanly return `supportedBaseline = false` (`INCONCLUSIVE`).
2. **JSteg PoV (`JpegStegAnalyzer`):** Evaluates positive/negative quantized AC coefficient pairs `{±2k, ±(2k+1)}` globally and progressively across the `|c| >= 2` AC scan stream (`5%–100%`).
3. **Fridrich 4×4 Calibration & F5 Shrinkage $\beta$:** Decodes the suspect JPEG to spatial pixels, crops `4×4` (`width-8, height-8`) to misalign the 8×8 DCT grid, re-compresses using the **exact extracted quantization tables**, and compares observed vs. calibrated AC histograms via normalized $L_1$ divergence (`AC L1`) and F5 shrinkage estimator:
   $$\hat{\beta} = \frac{h_{\text{cal}}(1)(h_{\text{obs}}(0) - h_{\text{cal}}(0)) + (h_{\text{cal}}(1) - h_{\text{cal}}(2))(h_{\text{cal}}(1) - h_{\text{obs}}(1))}{h_{\text{cal}}(1)^2 + (h_{\text{cal}}(1) - h_{\text{cal}}(2))^2}$$
4. **Double-JPEG Periodicity:** Checks alternating zero-dropouts/peaks (`comb` signature) across low-frequency AC modes `{1, 8, 9, 2, 16}` when an image was previously saved at a different quality factor.

---

## E. Code-Level Class Interaction Map

- **`Main.main` → `CliParser.parse`:** Validates command, options, and `--profile` against `{balanced, strict, sensitive}`; exits `1` on invalid CLI args.
- **`Main.runAnalysis` → `EvidenceHandler`:** `identifyImage` checks `Files.size <= 512 MB`, reads `ImageReader` dimensions (`<= 32768`, `<= 100M px`) **before** `ImageIO.read`; `computeHash` + `preserveEvidence` write read-only `evidence/forensic_copy_*` and append SHA-256 chain entries via `AuditLogger`.
- **`ExifExtractor` + `EntropyAnalyzer`:** Parse EXIF/GPS tags via Commons Imaging and compute intensity + LSB entropies.
- **Branch by Real Header Format:**
  - JPEG → `JpegStegAnalyzer.analyze(forensicCopy)` → populates `JpegResult`. Informational decoded `LsbAnalyzer` visuals generated (`isJpeg = true` skips invalid spatial verdicts).
  - PNG/BMP/TIFF → `LsbAnalyzer` + `SpatialFeatureAnalyzer` + `HeatmapGenerator` → populate `LsbResult`, `SpatialFeatureResult`, and 4 PNG visuals.
- **`FindingsGenerator.generateFindings`:** Evaluates texture metrics (`meanResidualEnergy >= 5.2` or `smooth <= 0.38`), `--profile` offset (`+0.025` strict, `-0.015` sensitive), and `--detectors` filter; emits structured `Finding` items (`NO_SIGNIFICANT_EVIDENCE` .. `HIGH_SUSPICION`, or `INCONCLUSIVE`).
- **`ReportGenerator` → `HtmlReportGenerator` → `EvidenceHandler.writeCaseManifest`:** Writes TXT/JSON/HTML, hashes deliverables, stores `deliverableHashes` in `case_manifest.json`.
- **`CaseVerifier.verifyCase`:** Recomputes audit log hash chain from `GENESIS_HASH`, verifies `evidence/forensic_copy_*` SHA-256, cross-checks `case_manifest.json` `sha256Hash` against the intact audit log's `HASH_CALCULATED` entry, and checks every deliverable SHA-256.

---

## F. Technology Stack

| Technology | Version / Artifact | Role in ISFA |
| :--- | :--- | :--- |
| **Java 21+** | `target 21` (Temurin `26.0.1`) | Core runtime, `BufferedImage`, `ImageIO`/`ImageReader`, `MessageDigest` (`SHA-256`), switch expressions. |
| **Maven + Shade** | `3.9.16` / `maven-shade-plugin:3.5.2` | Dependency management and single executable fat JAR (`target/stegdetect-1.0.0.jar`). |
| **Apache Commons Imaging** | `1.0.0-alpha5` | Pure-Java EXIF, TIFF, GPS, and Software tag parsing across JPEG/TIFF/PNG. |
| **Java2D (`java.awt`)** | Built-in JDK | Renders `histogram.png`, `anomaly_heatmap.png`, `residual_map.png`, `diff_map.png`, `payload_sweep_chart.png`, and synthetic scenes. |
| **JUnit 5 (Jupiter)** | `5.10.2` (`test` scope) | Automated 42-test unit, regression, security, and integration verification suite. |

---

## G. Dataset & Experimental Methodology

- **Active Real-Photo Corpus (`Kodak Lossless Suite`):** `24` uncompressed 24-bit RGB PNGs (`768×512` / `512×768`) fetched reproducibly via `scripts/fetch_datasets.sh` into `data/raw/kodak/` (excluded by `.gitignore`). External `data/raw/external/*.jpg` (`4` tracked JPEGs) support EXIF/test checks; stubs exist for `BOSSBase`, `BOWS2`, `Dresden`, and `RAISE` (requiring external conversion from `.pgm`/`.NEF`/`.jpg` to PNG/TIFF before `discoverRealPhotos()` ingests them).
- **Zero-Leakage Splitting:** `DatasetManager` assigns a unique `sourceId` to each original photo and routes the clean PNG cover, spatial stego image, Q85 clean JPEG, and Q85 stego JPEG into the exact same `train` (60%), `val` (20%), or `test` (20%) manifest file (`Test 39` enforces zero overlap).
- **Two Separate Evaluations (Do Not Mix Numbers):**
  1. **`evaluate` (`N = 102`, Kodak + controlled smooth/synthetic/noisy):** Global `Acc=78.43%, Rec=81.25%, Spec=75.93%, ROC-AUC=0.711`; JPEG `100.0% (AUC=1.000)`; Kodak Real Spatial `Acc=72.9%, Rec=62.5%, Spec=83.3%, AUC=0.727`.
  2. **`benchmark --payload-sweep` (`14` train / `10` unseen test Kodak sources):** Sweeps `0.001–0.10` bpp. Unseen clean `Rule Spec = 80.0% (FPR=20.0%)` vs `SPAM+ML Spec = 40.0% (FPR=60.0%)`. Sequential LSB reaches `AUC = 0.940` at `0.05` bpp and `0.960` at `0.10` bpp; Randomized LSB reaches `AUC = 0.770` (`SPAM+ML AUC = 0.750`) at `0.10` bpp; JSteg (`0.50` bpnac) & F5-Sim (`0.40` bpnac) both achieve `100% Rec, 100% Spec, AUC=1.000`. Note: `SpamClassifier` trains only on `0.05` & `0.10` bpp (`14` sources), so sub-0.05 bpp test points represent out-of-distribution payload shift.

---

## H. Forensic Output Deliverables Explained

| Output File | Meaning & How to Inspect |
| :--- | :--- |
| `evidence/forensic_copy_<name>` | Exact verified clone of original input; hashed immediately after copy to prove zero acquisition mutation. |
| `audit_log.txt` | Hash-chained operation ledger (`[PREV:64hex] [HASH:64hex]`). Every stage leaves a cryptographic breadcrumb. |
| `case_manifest.json` / `.txt` | Stores `caseId`, UUID `evidenceId`, `sha256Hash`, UTC + local timestamps, and `deliverableHashes` map. |
| `forensic_report.txt` | Complete 8-section console-free investigative report (metadata, entropy, channels, findings, disclaimer, conclusion). |
| `analysis_summary.json` | Machine-readable JSON (`Locale.ROOT`) containing all scalar metrics (`rsPayloadEstimate`, `spaPayloadEstimate`, `wsAvg`, `f5BetaEstimate`, etc.). |
| `forensic_report.html` | Visual HTML report with inline CSS; displays sibling PNG visualizations via relative `<img src="...">` links (keep inside case dir). |
| `lsb_plane.png` | Amplifies LSBs (`0` -> `0`, `1` -> `255`); clean images retain faint edge silhouettes, sequential stego shows solid white noise at top rows, ROI shows a sharp noise square. |
| `histogram.png` | Intensity PDF curves (R, G, B, Gray); reveals quantization gaps or extreme uniform noise. |
| `anomaly_heatmap.png` | 2D grid (`32×32` / `64×64`) shaded Blue -> Amber -> Red by max block RS/SPA/PoV score with white borders around statistically flagged blocks. |
| `residual_map.png` | Scaled Laplacian high-pass noise map `|4x - neighbors|` revealing smooth vs. heavily textured regions. |
| `diff_map.png` & `lsb_diff_map.png` | (`compare`) Exact RGB delta amplification (`*40`) and pure binary LSB XOR highlight map. |
| `batch_results.csv` & `batch_summary.json` | (`batch`) Multi-file summary table & JSON array across an evidence folder, preserving `CORRUPT`/`ERROR` rows safely. |
| `payload_sweep_chart.png` & `payload_sweep_report.txt` | (`benchmark`) Plot and table comparing Sequential, Randomized, Matching, and SPAM+ML AUC across `0.001–0.10` bpp. |

---

## I. Honest Limitations & Future Work

1. **Sub-0.02 bpp Stochastic / `±1` Matching Boundary:** Blind spatial stats hit the Kodak grain noise floor (`AUC 0.54–0.59`) below `0.02` bpp unless sequential or a known cover is available (`compare`).
2. **Film Grain & Noise False Positives:** High-grain Kodak scenes yield ~`17–20%` FPR; pure Gaussian/uniform random noise yields `100%` FPR due to maximal LSB randomness.
3. **`SpamClassifier` Calibration:** Currently trained on only `14` Kodak covers in `BenchmarkRunner` (`60%` clean FPR at threshold `0.50`) and unused during normal `analyze` classification.
4. **JPEG Scope:** Progressive (`SOF2`), lossless (`SOF3`), and arithmetic JPEGs (`SOF9..11`) return `INCONCLUSIVE`; `F5_SIM` models shrinkage only (not full matrix encoding); low-rate adaptive JPEG schemes (`J-UNIWARD` < `0.10` bpnac) require rich JPEG models (DCTR/GFR + Ensemble FLD).
5. **Local Audit Chain vs. PKI:** `audit_log.txt` detects casual modification/truncation, not cryptographic non-repudiation against an adversary holding OS write keys.
6. **Future Upgrades:** Train `SpamClassifier`/SRM-Ensemble offline on 10,000 converted BOSSBase+BOWS2 covers, implement DCTR/GFR JPEG features, add progressive `SOF2` scan decoding, and optionally add Ed25519 signing/RFC 3161 timestamping for `audit_log.txt`.

---

## J. 45 Panel Evaluation Questions & Precise Answers

### Concepts & Fundamentals
1. **Q: How does steganography differ from cryptography, and what if both are used?**  
   *A:* Cryptography hides meaning via ciphertext (making suspicion obvious); steganography hides existence inside an innocuous cover. When encrypted ciphertext is embedded via LSB replacement, the embedded bits are uniformly `50/50` `0`/`1`, which **strengthens** PoV/RS/SPA statistical signatures rather than hiding them.
2. **Q: Why does a JPEG re-save destroy PNG LSB steganography?**  
   *A:* Baseline JPEG transforms 8×8 RGB blocks to YCbCr, applies 2D DCT, divides by integer quantization matrices (`Q~85`), and rounds—introducing spatial rounding errors far larger than `±1`, obliterating bit 0. Test 21 proves PNG extracts 100% cleanly while JPEG save fails extraction.
3. **Q: Why is LSB Matching (`±1`) harder to detect than LSB Replacement?**  
   *A:* LSB replacement flips asymmetrically only within `{2k, 2k+1}` pairs (`setLsb`), leaving PoV and RS/SPA parity artifacts. LSB matching increments or decrements randomly (`±1`), so pixel value `4` moves symmetrically to `3` or `5`, preserving local pair asymmetries while still smoothing histogram high frequencies (measured by HCF-COM & SPAM).
4. **Q: Why can't Shannon entropy reliably detect a `5%` (`0.15` bpp) stego payload?**  
   *A:* Flipping 5% of bit-0 alters intensity values by at most `±1`, shifting global 8-bit grayscale entropy $H$ by $< 0.01$ bits/pixel—orders of magnitude smaller than natural scene variance ($[5.0, 7.6]$ bits/pixel).
5. **Q: Define `bpp` vs `bpc` in ISFA.**  
   *A:* `DatasetManager` and `BenchmarkRunner` compute `bpp = totalBits / (width * height)` over 3-channel RGB pixels, so max capacity is `3.0 bpp` (`1.0 bpc` = bits per channel sample).

### Architecture & Code Structure
6. **Q: Walk through what happens when `analyze image.png --full` runs.**  
   *A:* `Main.runAnalysis` initializes `CaseInfo` (validating regex `[a-zA-Z0-9_-]{1,64}`) and `EvidenceHandler`. It checks file size (`<= 512 MB`), reads `ImageReader` dimensions (`<= 32768`, `<= 100M px`) pre-allocation, computes SHA-256 (`HashUtil`), writes verified `evidence/forensic_copy_*`, extracts EXIF (`ExifExtractor`), computes entropy (`EntropyAnalyzer`), branches on format (`JPEG` → DCT pipeline vs. spatial → `LsbAnalyzer` + `SpatialFeatureAnalyzer` + `HeatmapGenerator`), generates consensus findings (`FindingsGenerator`), writes TXT/JSON/HTML (`ReportGenerator`), and records deliverable SHA-256 hashes (`case_manifest.json` + `AuditLogger`).
7. **Q: How does `EvidenceHandler` prevent OOM DoS or decompression bombs?**  
   *A:* `detectAndValidateBounds()` opens an `ImageInputStream` and queries `ImageReader.getWidth(0)` / `getHeight(0)` *before* `ImageIO.read()` allocates pixel memory, rejecting sizes `> 512 MB`, dimensions `> 32,768`, or pixels `> 100,000,000` (and `pixels * 3 > Integer.MAX_VALUE`).
8. **Q: Which classes actually perform `--profile` and `--detectors` filtering?**  
   *A:* `CliParser` validates `--profile` (`balanced`, `strict`, `sensitive`, etc.) and parses comma-separated `--detectors`; `Main` passes both to `FindingsGenerator.generateFindings(findings, profile, filterSet)`, shifting RS/SPA/WS thresholds (`+0.025` strict, `-0.015` sensitive) and selectively running detector rules.
9. **Q: Why does `ForensicFindings` inspect texture even inside `FindingsGenerator.analyzeLsb()`?**  
   *A:* It reads `SpatialFeatureResult.getMeanResidualEnergy()` and `getSmoothPixelFraction()`. When `resEnergy >= 5.2` or `smoothFrac <= 0.38`, `heavyTexture = true` adds a `textureMargin` (up to `+0.14`) to RS/SPA/WS thresholds so film grain isn't flagged as aggressively as smooth sky gradients.
10. **Q: Is `SpamClassifier` used during `analyze --full`?**  
    *A:* **No.** `SpatialFeatureAnalyzer` computes SPAM 686-D transitions (reporting `SPAM P(0,0,0)` and Markov entropy in reports), whereas `SpamClassifier` (14-D L2 logistic regression) is trained and evaluated **only** inside `BenchmarkRunner` (`benchmark --payload-sweep`).

### Spatial Statistical Algorithms
11. **Q: Why was `df` fixed to `validPairs` (`|V|`) in `PairsOfValuesAnalysis` instead of `|V|-1`?**  
    *A:* Under Westfeld–Pfitzmann's conditional model, the pair totals $n_i = h_{2i} + h_{2i+1}$ are fixed observations, leaving **one free variable per pair** (binomial $h_{2i} \sim \text{Bin}(n_i, 0.5)$). Thus each included pair ($n_i \ge 5$) contributes `1` independent degree of freedom, giving $\text{df} = |V|$.
12. **Q: Why does `MathUtil.chiSquarePValue` return `p ≈ 1.0` when pairs match?**  
    *A:* `MathUtil.chiSquarePValue` computes the upper survival probability $Q(\text{df}/2, \chi^2/2) = P(X^2 \ge \chi^2_{\text{obs}})$. When observed `{2i, 2i+1}` counts equalize, $\chi^2 \to 0$, so `p → 1.0` (strong match to uniform stego null). Natural covers have $\chi^2 \gg \text{df}$, giving `p → 0.0`.
13. **Q: What did `WindowedLsbAnalysis` fix for row-boundary wrapping, and how does it handle tiny sequential stego?**  
    *A:* Older code checked flat index `i` vs `i+1`, erroneously pairing pixel `(width-1, y)` at the right edge with `(0, y+1)` at the far left! Both `LsbAnalyzer` and `WindowedLsbAnalysis.computeRasterSliceMetrics` now explicitly exclude `(i % width) == (width - 1)`. For short sequential payloads, `WindowedLsbAnalysis` runs a `128`/`256`-pixel fine origin probe contrasting head metrics vs quiet tail metrics, while `PairsOfValuesAnalysis.progressivePrefixScan` scans prefixes starting at `0.8%`.
14. **Q: How does `RsAnalysis` avoid the 100%-payload mathematical singularity?**  
    *A:* At $p = 1.0$, $R_M \approx S_M$ ($d_0 \approx 0, d_1 \approx 0$) while $R_{-M} \ne S_{-M}$ ($|d_{-0}| > 0.03$), causing $a = 2(d_1+d_0) \to 0$ or sampling noise to push the discriminant negative. `solveFridrichQuadratic` catches `|d0|<0.02 && |d1|<0.02 && |d_0|>0.03` and returns `1.0`, otherwise picking the physical root $x \le 0$ minimizing $|x|$ (`p = x / (x - 0.5)`). Evaluates both `1×4` H and `4×1` V groups.
15. **Q: Explain Dumitrescu's Sample Pair Analysis (`SPA`) trace sets $(X, Y, W, Z)$.**  
    *A:* Adjacent H/V pixel pairs $(u, v)$ are counted into $X$ (`v even, u<v` or `v odd, u>v`), $Y$ (`v even, u>v` or `v odd, u<v`), $W$ (identical top 7 bits, $u \ne v$), and $Z$ ($u=v$). In clean smooth images, flipping parity symmetry makes $E[X] \approx E[Y]$. Embedding at rate $p$ shifts counts cleanly along `0.5(W+Z)p² - (Z+Y-X)p + (Y-X) = 0`. Notice if `discriminant < 0` at saturation (`c > 0, b < 0`), ISFA returns the quadratic vertex `-b / (2a)`.
16. **Q: Why does `WindowedLsbAnalysis` use `bit1Flip` alongside `bit0Flip` in 2D spatial blocks?**  
    *A:* Fine textured patches or additive sensor noise disrupt bit 1 (`(v >> 1) & 1`) alongside bit 0. Pure spatial LSB replacement flips **only bit 0**, keeping `blockBit1Flip` near natural levels—so checking `blockFlip - blockBit1Flip >= 0.15` prevents busy edges/grass patches from triggering false block alerts.
17. **Q: Why does `FindingsGenerator` require multi-channel (`blkChannels >= 2` or `>= 2` blocks) consensus on RGB images?**  
    *A:* Across `432` RGB 32×32 tiles in a natural photograph, a single channel can hit a chance edge artifact. Requiring $\ge 2$ channels or $\ge 2$ anomalous blocks eliminated the false `HIGH_SUSPICION` on clean Kodak test crops while still catching true RGB ROI payloads.
18. **Q: How does Weighted Stego (`WS`) weight pixels differently from RS and SPA?**  
    *A:* RS/SPA weight every pixel equally; WS predicts each center pixel from its 4 cardinal neighbors and weights the residual $(x - \bar{x})(x - \hat{x})$ by $w = (5 + \sigma_{\text{local}}^2)^{-1}$, giving smooth sky/background pixels high leverage and down-weighting noisy textures.
19. **Q: Explain Calibrated HCF-COM for LSB matching detection.**  
    *A:* Adding `±1` independent noise convolves the intensity PMF with kernel `[0.25, 0.5, 0.25]` (low-pass filter), reducing high-frequency energy in the histogram's DFT magnitude and pulling its center-of-mass (COM) down relative to the 2×2 box-downsampled calibration reference.
20. **Q: How are the 686 dimensions of `SPAM` constructed in `SpatialFeatureAnalyzer`?**  
    *A:* Adjacent pixel differences are clamped to `T = 3` (`[-3..+3]`, `7` states). Triples `(d1, d2, d3)` form `7³ = 343` directional Markov states. Summing forward & reverse horizontal/vertical paths gives `343` cardinal normalized frequencies; summing major/minor diagonals forward & reverse gives `343` diagonal frequencies (`686` total).

### JPEG DCT Analysis
21. **Q: How does ISFA inspect JPEG DCT coefficients without calling `libjpeg` or Python?**  
    *A:* `JpegDctExtractor` parses raw bytes directly: locates `SOF0`/`SOF1`, `DQT`, `DHT` Huffman lengths/symbols, `DRI` restart intervals, strips `0xFF 0x00` byte stuffing, traverses interleaved MCUs, decodes DC differential categories and AC run-length tokens (`ZRL` `0xF0`, `EOB` `0x00`), and de-zigzags into `int[blocks][64]`.
22. **Q: What happens if a progressive (`SOF2`) or arithmetic (`SOF9`) JPEG is analyzed?**  
    *A:* `JpegDctExtractor` reads the marker name, returns `supportedBaseline = false`, and `FindingsGenerator` explicitly emits **`INCONCLUSIVE`** rather than printing `0%` clean or misleading decoded spatial LSB warnings.
23. **Q: How did we prevent malformed JPEG DoS attacks?**  
    *A:* Audited and fixed in `[H-03]`: `JpegDctExtractor` now breaks immediately if `segLen < 2` (preventing backward-offset infinite loops), enforces `MAX_FILE_SIZE_BYTES` and `MAX_IMAGE_PIXELS`, and validates sampling factors `∈ [1..4]` and table IDs `< 4`.
24. **Q: Why does JSteg PoV skip `c ∈ {-1, 0, +1}`?**  
    *A:* Classic JSteg skips `0` (preserving sparsity) and `±1` (so setting LSB `0` doesn't collapse `±1` to `0` unrecoverably). Therefore PoV pairs start at `|c| >= 2`: `{2,3}, {4,5}, ..., {-2,-3}`. Note ISFA's progressive JSteg scan follows the exact block-order `[1..63]` stream used in `JpegStegEmbedder` (whereas classic JSteg uses zigzag order).
25. **Q: What is the key principle of 4×4 cropped calibration in `JpegStegAnalyzer`?**  
    *A:* Cropping 4 pixels on top and left misaligns all 8×8 DCT block boundaries during re-compression (using the **exact quantization tables** parsed from the suspect JPEG's `DQT`!). This visually identical crop destroys block-specific stego perturbations and yields a clean reference AC histogram closely matching the un-embedded cover.
26. **Q: How faithful is `JpegStegEmbedder.Mode.F5_SIM` to Westfeld's original F5 algorithm?**  
    *A:* Honest distinction: `F5_SIM` implements F5's **shrinkage toward zero** (`|c| -> |c|-1`, inflating zeros relative to `±1`) on shuffled non-zero AC slots so we can benchmark Fridrich's `F5 beta` calibration estimator. It does *not* implement F5's `(1, n, k)` Hamming matrix encoding or permutative straddling.

### Machine Learning, Datasets & Benchmarks
27. **Q: Explain `SpamClassifier` mathematically and why its clean FPR was `60%` in the benchmark.**  
    *A:* `SpamClassifier` fits a class-balanced L2-regularized Logistic Regression ($\lambda = 0.05$, 400 gradient steps, z-score standardized on training split only) over 14 pooled spatial+SPAM features. Because it trains exclusively on only `14` Kodak sources using `{0.05, 0.10}` bpp payloads and evaluates with a fixed `0.50` probability cutoff on `10` unseen clean photos (plus out-of-distribution `0.001–0.02` bpp), its clean specificity dropped to `40.0%` (`60%` FPR), proving why raw `AUC` (`0.750` at `0.10` bpp) must always be reported alongside clean FPR.
28. **Q: How does ISFA prevent train/test data leakage?**  
    *A:* `DatasetManager` assigns a single `sourceId` (e.g., `SRC-REAL-001`) to each original photo and routes its clean PNG, spatial stego, Q85 clean JPEG, and Q85 stego JPEG into the *same* split (`train`, `val`, or `test`). `BenchmarkRunner` also splits at raw photo level (`14` train photos vs `10` unseen test photos).
29. **Q: Which datasets in `data/README.md` work out of the box vs require pre-processing?**  
    *A:* `Kodak` (`24` PNGs via `fetch_datasets.sh`) works immediately. `BOSSBase`/`BOWS2` (`.pgm`), `RAISE` (`.NEF`), and `Dresden`/external `.jpg` require conversion to `.png`/`.tif` first because `discoverRealPhotos()` only matches `.png/.bmp/.tif/.tiff`.
30. **Q: Why do `evaluate` (`N=102`) and `benchmark --payload-sweep` report different numbers?**  
    *A:* They are separate experiments: `evaluate` mixes `24` Kodak covers + `24` spatial stego (`0.01–0.75` bpp) + `24` JPEGs + smooth/synthetic/noisy stress controls (`N=102`), whereas `benchmark` sweeps only `10` unseen Kodak test photos across `0.001–0.10` bpp with separate Q85 JPEG and 96×96 ROI evaluations.
31. **Q: Why did `benchmark` on synthetic fallback images (`--raw <empty>`) show `JPEG Spec = 0.0%` while real Kodak showed `Spec = 100.0%`?**  
    *A:* Procedural Java2D scenes have flat skies and vector edges whose DCT AC distributions collapse mostly to `0`/`±1` with sharp artificial boundaries, breaking natural photographic 4×4 calibration baselines—confirming why genuine photographs are mandatory for JPEG calibration evaluation.
32. **Q: Why did `Noisy Carriers` get `Spec = 0%`, `FPR = 100%` in `evaluate`?**  
    *A:* `generateNoiseImage` draws uniform/Gaussian independent pixel values (`H ≈ 7.99`). Every adjacent pixel has `0.50` uncorrelated LSB transitions and equalized PoV pairs—mathematically indistinguishable from 100% LSB replacement! That validates why detectors trigger and why `FindingsGenerator` warns against noise false positives.
33. **Q: Explain why PR-AUC vs ROC-AUC differs on `Medium Payload` (`ROC=0.933`, `PR=0.543`).**  
    *A:* Look at sample counts in `evaluate`: `Medium Payload` compares `4` stego samples against `30` clean controls (`26 TN + 4 FP`), giving an imbalanced base rate (`4/34 = 11.8%`) where any top-ranked clean grain FP (`kodim08`/`kodim18`) lowers Precision at high thresholds—lowering `PR-AUC` much more sharply than `ROC-AUC`.

### Evidence Preservation, Security & Verification
34. **Q: How does `StegoEmbedder` sample random pixels in $O(k)$ memory instead of $O(W \times H)$?**  
    *A:* `sampleRandomSlots` runs partial sparse Fisher–Yates over a `HashMap<Integer, Integer> swapped` table for only `k` embedded bits (`32 + payloadBits`). On a 100-megapixel image with a 1 KB payload, it allocates a few thousand map entries instead of a `300 MB` slot array.
35. **Q: What guarantees does `AuditLogger` + `CaseVerifier` actually provide—and what does it NOT guarantee?**  
    *A:* Each log entry hashes `prevHash | timestamp | operation | details` (`GENESIS = "0"*64`). `CaseVerifier` validates the log chain, checks `evidence/forensic_copy_*` SHA-256, cross-checks `case_manifest.json`'s `sha256Hash` against the intact audit log's `HASH_CALCULATED` line, and verifies all deliverable hashes. **Limitation:** Because it uses un-keyed local SHA-256, it provides **tamper-evidence** against edits/truncation, *not* cryptographic non-repudiation against someone with full write access regenerating every file.
36. **Q: What security bugs were found and fixed during the repository audit?**  
    *A:* Four major hardening fixes: (1) `CaseVerifier` previously returned `PASS` if `deliverableHashes` was deleted from `case_manifest.json` or if both manifest & copy were swapped without touching the audit log (`[H-01]`); (2) `AuditLogger.verifyLogIntegrity` crashed with `StringIndexOutOfBoundsException` on mid-line truncation (`[H-02]`); (3) `JpegDctExtractor` looped infinitely on `segLen < 2` (`[H-03]`); (4) `ImageComparator` lacked pre-decode bounds checks (`[M-04]`).
37. **Q: Is `forensic_report.html` truly standalone single-file HTML?**  
    *A:* CSS is inline and requires no internet, **however** the 4 PNG visualizations are linked via relative URLs (`<img src="lsb_plane.png">`), so the `.html` file must remain inside its case directory alongside the `.png` deliverables.
38. **Q: How does `ImageComparator` tell steganography apart from ordinary image editing (cropping/brightness)?**  
    *A:* Spatial LSB embedding creates exclusively **`±1`** (`plusMinusOneChanges > 0`, `largerThanOneChanges == 0`) high-PSNR (`> 58 dB`) noise localized in plane 0 (`bitPlaneChangedCounts[0]`), whereas cropping causes dimension mismatches (`dimensionMismatch=true`) and brightness/filter edits alter higher bit planes (`largerThanOneChanges > 0`).

### QA, Edge Cases & Performance
39. **Q: Why did `generatePhotographicScene` throw `ArithmeticException: / by zero` during audit testing?**  
    *A:* `width - 80` became `0` when `Test 36` passed an `80×64` image into `(sceneId * 37) % (width - 80)`. Guarded with `Math.max(1, width - 80)` (`[M-02]`).
40. **Q: How does `batch` handle corrupted files or filenames containing commas?**  
    *A:* Pre-audit, `ImageIO` exceptions were dropped from CSV and commas weren't quoted. Post-fix (`[M-03]`), `Main.runBatch` RFC-4180 escapes filenames, catches both `null` reads and header `IIOException`s as `CORRUPT`/`ERROR` rows in `batch_results.csv`, and writes valid `batch_summary.json`.
41. **Q: Why use `Locale.ROOT` across `String.format` calls?**  
    *A:* On European/non-US locales (`de_DE`, `fr_FR`), default `String.format("%.4f", x)` writes commas (`0,1234`), breaking JSON numbers, CSV columns, and filename patterns (`[L-02]`).
42. **Q: Does `verify-case` work from either full path or `--output <base> <CASE_ID>`?**  
    *A:* Yes: `Main.runVerifyCase` checks if the target exists as a directory first; if not, it resolves `cli.getOutputDirectory().resolve(target)`.
43. **Q: Why does `benchmark` use `SPAM_P0`, `WS`, `RS`, `SPA` instead of directly training Logistic Regression on all 686 SPAM bins?**  
    *A:* With only `14` Kodak training images, fitting `686` weights + bias heavily under-determines the linear system ($p \gg n$), causing severe overfitting. Compressing SPAM 686-D into cardinal/diagonal center masses & parity asymmetry gives `14` regularized features—though even `14` features on `14` photos still need larger datasets (`BOSSBase` 10,000+) for stable calibration.
44. **Q: What happens on grayscale PNGs inside `LsbAnalyzer`?**  
    *A:* `allChannelsEqual` stays `true` (`r == g == b` for every pixel). `LsbAnalyzer` skips redundant RS/SPA/PoV/Windowed passes on G & B, marks `lsb.isGrayscale() == true`, and `FindingsGenerator` avoids triple-counting one channel as multi-channel RGB corroboration.
45. **Q: What is your crisp 20-second answer if the panel asks: *"Can ISFA catch ANY secret message in ANY image?"***  
    *A:* **No—and claiming yes would be scientifically false.** Blind statistical steganalysis faces an information-theoretic SNR floor: on `Kodak` photographs, ISFA reliably detects sequential LSB down to `0.02–0.10` bpp (`AUC 0.74–0.96`), randomized LSB above `0.05–0.15` bpp (`AUC 0.77 -> 0.93`), and baseline JPEG JSteg/F5-shrinkage (`AUC 1.000`). Below `0.01` bpp stochastic `±1` matching requires high-dimensional SRMs trained on thousands of camera-matched covers—or deterministic `compare` when a reference cover exists.
