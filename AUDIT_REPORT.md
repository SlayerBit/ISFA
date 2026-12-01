# ISFA Complete Repository Audit Report

> **Project:** ISFA / StegDetect — Image Steganalysis & Forensic Analyzer  
> **Repository / Commit:** `SlayerBit/ISFA` (`main` @ `014e857`, *"Initial release: ISFA image steganalysis CLI"*)  
> **Audit Date:** `2026-12-01` | **Runtime Environment:** OpenJDK `26.0.1` (Maven `3.9.16`, Java 21 source/target, macOS `26.5` `aarch64`)  
> **Audit Scope:** Full 40 production Java files + JUnit 5 test suite + Maven config + datasets + CLI workflows

---

## 1. Executive Audit Verdict

The `SlayerBit/ISFA` repository genuinely contains a working, pure-Java 21 CLI image steganalysis application (`40` production classes, shaded JAR `target/stegdetect-1.0.0.jar`). All claimed spatial detectors (`PoV`, `RS`, `SPA`, `Weighted Stego`, `Windowed/2D Spatial Blocks`, calibrated `HCF-COM`, `SPAM 686-D`), JPEG `SOF0` bitstream DCT analysis (`JSteg`, 4×4 calibrated `F5_SIM`, Double-JPEG periodicity), known-cover differential comparator, and SHA-256 hash-chained case auditing actually exist and execute.

However, deep code review and runtime validation identified **11 genuine defects and discrepancies** across case-verification security, JPEG bitstream bounds safety, image comparison reporting, CLI option enforcement, `DatasetManager` image generation, CSV/JSON escaping, test resource paths, and documentation accuracy (most notably `SpamClassifier`'s unseen clean FPR and model type, non-embedded HTML `<img>` paths, and `PGM`/RAW dataset support claims). **All code defects were fixed minimally and verified with 10 new regression tests (`32 -> 42` tests, 100% passing) and post-fix CLI benchmark validation.**

---

## 2. Complete Repository & File Inventory (`100%` Inspected)

### Toolchain & Build Dependencies (`pom.xml`)
- **Compiler Target:** Java 21 (`maven-compiler-plugin:3.12.1`), UTF-8 encoding.
- **Dependencies:** `org.apache.commons:commons-imaging:1.0.0-alpha5` (EXIF/TIFF metadata), `org.junit.jupiter:junit-jupiter:5.10.2` (`test` scope).
- **Packaging:** `maven-shade-plugin:3.5.2` producing `target/stegdetect-1.0.0.jar` (`Main-Class: com.stegdetect.Main`).

### Reviewed Production Classes (`40 / 40`) & Test Artifacts (`1 / 1`)

| Package | File Path | LOC | Audit Status & Notes |
| :--- | :--- | :---: | :--- |
| Root CLI | `src/main/java/com/stegdetect/Main.java` | 465 | **Fixed** (`batch` CSV escaping + JSON export + safe size check + `--profile`) |
| `cli` | `src/main/java/com/stegdetect/cli/CliParser.java` | 283 | **Fixed** (reject invalid `--profile`, reject trailing tokens on `doctor`/`list-detectors`) |
| `analysis` | `EntropyAnalyzer.java` | 92 | Verified (BT.601 rounded gray entropy + RGB + binary LSB entropies) |
| `analysis` | `PairsOfValuesAnalysis.java` | 151 | Verified (`df = max(1, validPairs)` + progressive prefix scan `0.8%–100%`) |
| `analysis` | `RsAnalysis.java` | 190 | Verified (1×4 H + 4×1 V groups, 100%-payload stability) |
| `analysis` | `SamplePairAnalysis.java` | 207 | Verified (Dumitrescu `X, Y, W, Z` + vertex fallback) |
| `analysis` | `WindowedLsbAnalysis.java` | 445 | Verified (1D origin probe 128/256 px + 2D grid Bonferroni & MAD filter) |
| `analysis` | `LsbAnalyzer.java` | 270 | Verified (no row-boundary wrap; grayscale deduplication; visual artifact gen) |
| `analysis` | `SpatialFeatureAnalyzer.java` | 374 | Verified (WS, calibrated HCF-COM, SPAM 686-D, LSB AC1/AC2, residual map) |
| `analysis` | `SpamClassifier.java` | 151 | **Cleaned/Audited** (removed dead `cardEdge`; confirmed benchmark-only L2 LogReg) |
| `analysis` | `ImageComparator.java` | 231 | **Fixed** (added pre-decode bounds check, mismatch reports, `psnrDb` + `escapeJson`) |
| `analysis` | `FindingsGenerator.java` | 632 | Verified (texture-calibrated thresholds, `--profile`, `--detectors` filter) |
| `jpeg` | `JpegDctExtractor.java` | 401 | **Fixed** (`segLen < 2` loop DoS guard, `SOF3`/`SOF9..11`, bounds checks) |
| `jpeg` | `JpegStegAnalyzer.java` | 350 | Verified (`JSteg` global/prog PoV, 4×4 Q-table calibration, `F5 beta`, Double-JPEG) |
| `jpeg` | `JpegStegEmbedder.java` | 373 | Audited (`JSTEG`, shrinkage-only `F5_SIM`, `UERD_SIM`, Annex K baseline encoder) |
| `evidence` | `EvidenceHandler.java` | 290 | **Fixed** (`escapeJson` control chars; `ImageReader` bounds check verified) |
| `evidence` | `CaseVerifier.java` | 123 | **Fixed** (blocked stripped `deliverableHashes` bypass + audit hash cross-check) |
| `metadata` | `ExifExtractor.java` | 213 | **Fixed** (`Locale.ROOT` formatting on GPS coordinates) |
| `model` | `CaseInfo.java` | 141 | Verified (strict regex `CaseId`, `EVD-` UUID suffix, UTC/local ISO formatters) |
| `model` | `ComparisonResult.java`, `EntropyResult.java`, `ForensicFindings.java`, `ImageInfo.java`, `JpegResult.java`, `LsbResult.java`, `MetadataResult.java`, `SpatialFeatureResult.java` | 782 | **Fixed** `ImageInfo` (`Locale.ROOT` formatting); all getters/types verified |
| `data` | `StegoEmbedder.java` | 328 | Verified (exact sparse Fisher–Yates `O(k)`, `±1` matching, ROI, round-trip verify) |
| `data` | `DatasetManager.java` | 629 | **Fixed** (`generatePhotographicScene` `% 0` bug on `width=80`, `escapeCsv`, `escapeJson`, `Locale.ROOT`) |
| `evaluation` | `DatasetEvaluator.java` | 270 | **Fixed** (tracks `missingFiles`; fails loudly if `0` images exist on disk) |
| `evaluation` | `BenchmarkRunner.java` | 329 | **Fixed** (prints `SPAM+ML Spec` on clean controls + small-split leakage warning) |
| `evaluation` | `MetricsCalculator.java` | 174 | Verified (exact trapezoidal ROC-AUC/PR-AUC, Wilson 95% CI formula) |
| `reporting` | `ReportGenerator.java` | 353 | **Fixed** (`escapeJson` escaping `\n`, `\r`, `\t`, control chars) |
| `reporting` | `HtmlReportGenerator.java`, `HistogramGenerator.java`, `HeatmapGenerator.java`, `ChartGenerator.java` | 584 | Audited (`HtmlReportGenerator` links sibling `.png` files cleanly via relative `<img>`) |
| `util` | `AuditLogger.java` | 140 | **Fixed** (bounds & 64-hex validation preventing mid-line truncation `StringIndexOutOfBoundsException`) |
| `util` | `HashUtil.java`, `MathUtil.java` | 218 | Verified (streaming SHA-256; Lanczos gamma & continued-fraction incomplete gamma) |
| `test` | `src/test/java/com/stegdetect/StegDetectTest.java` | 868 -> 1121 | **Fixed** Test 4 path (`data/raw/external/fruits.jpg`); **Added Tests 33–42** |
| Resources/Data | `src/test/resources/corrupted_image.png`, `scripts/fetch_datasets.sh`, `examples/` (8 files), `data/raw/external/*.jpg` (4 tracked), `data/manifests/`, `data/splits/` | — | 100% inspected (`24` Kodak PNGs on disk in `data/raw/kodak/`, gitignored) |

*Audit Coverage:* `40 / 40` production classes (`100%`) and `1 / 1` test suite (`100%`) inspected directly via source reads. Zero uninspected files.

---

## 3. Audit Findings Ranked by Severity

### High Severity

#### [H-01] `CaseVerifier` Verification Bypasses (Deleted `deliverableHashes` & Forged Manifest)
- **Location:** `src/main/java/com/stegdetect/evidence/CaseVerifier.java` lines 64–101.
- **Defect & Impact:**
  1. When `deliverableHashes` was removed or malformed in `case_manifest.json`, `extractDeliverableHashes()` returned an empty map (`checked = 0, failed = 0`), causing `pass = auditIntact && copyVerified && (failed == 0)` to evaluate to **`true` (`PASS`)** even if `forensic_report.txt` had been altered.
  2. `CaseVerifier` never cross-checked `case_manifest.json`'s `"sha256Hash"` against the `HASH_CALCULATED` entry inside `audit_log.txt`, allowing paired replacement of `case_manifest.json` + `evidence/forensic_copy_*` while leaving `audit_log.txt` intact.
- **Fix Applied:** Required `!recordedDeliverables.isEmpty()` and `checked > 0`, and added `extractAuditEvidenceHash(auditLog)` to enforce equality between `case_manifest.json`'s `sha256Hash` and the intact audit log's `HASH_CALCULATED` record.
- **Verification:** `StegDetectTest` Test 38 (`testCaseVerifierAntiBypass`) reproduces both attacks and asserts `overallPass == false`. Live `verify-case` confirms `Manifest vs Audit Hash: PASS` on intact cases.

#### [H-02] `AuditLogger.verifyLogIntegrity` Throws `StringIndexOutOfBoundsException` on Truncation
- **Location:** `src/main/java/com/stegdetect/util/AuditLogger.java` lines 102–118.
- **Defect & Impact:** `line.substring(prevIdx + 7, prevIdx + 7 + 64)` and `hashIdx` slicing threw an uncaught runtime `StringIndexOutOfBoundsException` if a log line was truncated inside a hash or `hashIdx <= prevIdx`, crashing `verify-case` instead of returning `false`.
- **Fix Applied:** Added bounds checks (`prevIdx + 71 > line.length()`, `hashIdx + 71 > line.length()`, `hashIdx <= prevIdx`) and regex check `^[0-9a-f]{64}$`.
- **Verification:** `StegDetectTest` Test 37 (`testAuditLogMidLineTruncation`) cleanly verifies `false` return without exception.

#### [H-03] `JpegDctExtractor` Infinite Loop DoS (`segLen < 2`) & Missing Marker Guards
- **Location:** `src/main/java/com/stegdetect/jpeg/JpegDctExtractor.java` lines 96–230.
- **Defect & Impact:** A crafted JPEG marker with `segLen < 2` (e.g., `FF E0 00 00`) set `segEnd = pos + 0 = pos`, moving the parser offset `pos` backward on every iteration into a **permanent infinite loop**. `Files.readAllBytes` also lacked a file-size cap; arithmetic/lossless SOF markers (`SOF3`, `SOF9`, `SOF10`, `SOF11`) returned `"UNKNOWN"`; and `hSample`/`vSample`/`tableId` lacked bounds checks.
- **Fix Applied:** Added `if (segLen < 2) break;`, `EvidenceHandler.MAX_FILE_SIZE_BYTES` check before reading bytes, switch naming for `SOF3`/`SOF9..11`, and bounds validation for `hSample/vSample` (`[1..4]`), `quantTableId/dcId/acId < 4`, `totalSyms <= 256`, and `MAX_IMAGE_PIXELS`.
- **Verification:** `StegDetectTest` Test 35 (`testJpegParserEdgeCasesAndJsteg`) terminates cleanly on `0xFF 0xE0 0x00 0x00`, identifies `SOF9`, and verifies `JSteg` detection.

### Medium Severity

#### [M-01] `BenchmarkRunner` Omitted `SPAM+ML` Clean Control Specificity (`FPR = 60.0%` Hidden)
- **Location:** `src/main/java/com/stegdetect/evaluation/BenchmarkRunner.java` lines 53–56, 126–130.
- **Defect & Impact:** The payload sweep printed `Unseen Clean Controls (N=10): Specificity=80.0% | FPR=20.0%` covering only rule-based predictions, masking the fact that `SpamClassifier` (trained on only 14 images at `0.05` & `0.10` bpp) had **Specificity = 40.0% (`FPR = 60.0%`, `FP = 6/10`)** at threshold `0.50` on the same 10 unseen clean controls! Thus `SPAM+ML`'s `60%` recall at `0.001–0.01` bpp reflected a low/biased decision boundary rather than genuine signal (`AUC = 0.54–0.57`). Also silently collapsed train/test when `photos.size() < 3`.
- **Fix Applied:** Computed and printed `SPAM+ML Spec` / `FPR` explicitly on unseen clean controls alongside `Rule Spec`, adjusted `splitIdx = Math.max(1, ...)` with an explicit train/test overlap warning when `< 2` images exist.
- **Verification:** Verified live via `benchmark --payload-sweep` (`task-570`): both `Rule Spec=80.0%` and `SPAM+ML Spec=40.0% (FPR=60.0%)` are reported transparently.

#### [M-02] `DatasetManager.generatePhotographicScene` Division by Zero on `width <= 80`
- **Location:** `src/main/java/com/stegdetect/data/DatasetManager.java` lines 544–548 (pre-fix lines 519–523).
- **Defect & Impact:** `int sunX = 40 + (sceneId * 37) % (width - 80);` threw `ArithmeticException: / by zero` whenever `width == 80` (discovered when writing Test 36!), and negative/zero modulo on small dimensions (`height < 6`).
- **Fix Applied:** Guarded moduli with `Math.max(1, width - 80)`, `Math.max(1, height / 3)`, and `Math.max(1, height / 6)`.
- **Verification:** `StegDetectTest` Test 36 (`80×64`) passes cleanly.

#### [M-03] `CliParser` & `Main.batch` Contract Gaps (Ignored Flags, Missing `batch_summary.json`, Unescaped CSV)
- **Location:** `src/main/java/com/stegdetect/cli/CliParser.java` lines 77–79, 146–155, 198–200; `src/main/java/com/stegdetect/Main.java` lines 370–419.
- **Defect & Impact:** `CliParser --help` claimed `batch` exports `CSV/JSON`, but `Main` only wrote `batch_results.csv` (and dropped `Exception`-throwing files from CSV while quoting nothing); invalid `--profile` strings silently defaulted to `balanced`; `doctor`/`list-detectors` silently ignored unknown trailing arguments.
- **Fix Applied:** Enforced `--profile` validation, rejected trailing arguments on `doctor`/`list-detectors`, exported both RFC-4180 escaped `batch_results.csv` and valid `batch_summary.json` (recording `CORRUPT`/`ERROR` entries in both), and honored `--profile` in `batch`.
- **Verification:** `StegDetectTest` Tests 33 & 41 plus live `batch --input examples` validated programmatically via Python `json.load` and `csv.reader`.

#### [M-04] `ImageComparator` Missing Bounds Check, Missing Mismatch Reports & `psnrDb` Omission
- **Location:** `src/main/java/com/stegdetect/analysis/ImageComparator.java` lines 24–52, 174–231.
- **Defect & Impact:** Decoded cover/suspect images directly without `ImageReader` dimension/size bounds validation; skipped writing `comparison_report.txt` and `comparison_summary.json` whenever `dimensionMismatch == true`; omitted `psnrDb` from `comparison_summary.json`.
- **Fix Applied:** Added `validateSafeImage()` (`MAX_FILE_SIZE_BYTES`, `MAX_DIMENSION`, `MAX_IMAGE_PIXELS`), wrote reports even on dimension mismatches, added `psnrDb` (`null` when `INF`) and proper JSON escaping.
- **Verification:** `StegDetectTest` Test 36 passes.

#### [M-05] Incomplete `escapeJson`, Unescaped `dataset_manifest.csv`, and Silent `N=0` in `DatasetEvaluator`
- **Locations:** `EvidenceHandler.java` (281), `ReportGenerator.java` (349), `DatasetManager.java` (425–489), `DatasetEvaluator.java` (69–77, 154).
- **Defect & Impact:** `escapeJson` did not escape `\n`, `\r`, `\t`, control chars; `writeManifestCsv` lacked RFC-4180 quoting; `DatasetEvaluator` silently exited with `0` evaluated samples if manifest image files were absent (e.g., fresh Git clone before fetching Kodak covers).
- **Fix Applied:** Full control-character `escapeJson` across all writers, `escapeCsv` in `DatasetManager` + `Main`, `missingFiles` warnings and fail-fast `IOException` when `0` referenced images exist on disk.
- **Verification:** `StegDetectTest` Tests 40 & 41 + Python `csv.reader`/`json.load` on regenerated `dataset_manifest.csv` (`103` rows, `22` cols).

### Low Severity

#### [L-01] `StegDetectTest.java` Line 136 Wrong Path (`data/external/fruits.jpg` vs `data/raw/external/fruits.jpg`)
- **Impact:** Real-JPEG EXIF branch silently skipped during every `mvn test` run. **Fixed** to `data/raw/external/fruits.jpg`.

#### [L-02] Locale-Dependent Decimal Formatting & Dead Variable
- **Locations:** `ExifExtractor.java` (199–201), `ImageInfo.java` (48–50), `DatasetManager.java` (197), `SpamClassifier.java` (41, 55 `cardEdge` unused).
- **Fix Applied:** Standardized `Locale.ROOT` formatting on GPS/file-size/stego filenames and removed unused `cardEdge`. *(Minor console `toString()` methods in detector POJOs retain standard `String.format`.)*

### Informational / Methodological & Documentation Reconciliation Items

1. **Local Hash Chain vs. Non-Repudiation:** `AuditLogger` + `CaseVerifier` use an un-keyed local SHA-256 chain. This catches accidental corruption or partial tampering, **not** a threat actor with full write access who regenerates `audit_log.txt` and `case_manifest.json` from scratch (requires external HSM/PKI signatures or remote append-only anchoring).
2. **`SpamClassifier` Architecture & Scope:** `SpamClassifier` is a **14-D L2-regularized Logistic Regression** model trained exclusively inside `BenchmarkRunner` (`benchmark --payload-sweep`); it is **not** invoked during standard `analyze` or `batch` execution. Earlier documentation erroneously described it as a nearest-centroid model.
3. **`HTML` Report Self-Containment:** `HtmlReportGenerator` inlines CSS cleanly, but embeds the 4 PNG visualizations via relative `<img src="lsb_plane.png">` references rather than base64 data URIs—meaning `forensic_report.html` requires its sibling PNGs inside the case directory.
4. **JPEG `F5_SIM` Scope:** `JpegStegEmbedder.Mode.F5_SIM` simulates F5's coefficient shrinkage (`|c| -> |c|-1` toward zero) on random non-zero AC slots; it does **not** implement F5 matrix encoding `(1, n, k)` or permutative straddling.
5. **Dataset Support Reality (`DiscoverRealPhotos`):** `DatasetManager.discoverRealPhotos()` only reads `.png`, `.bmp`, `.tif`, `.tiff` via standard Java `ImageIO`. `BOSSBase`/`BOWS2` (`.pgm`), `RAISE` (`.NEF`), and `Dresden`/external `.jpg` files (`baboon.jpg`, `butterfly.jpg`, `fruits.jpg`, `lena.jpg`) are not ingested until converted externally. On a fresh Git clone, tracked `data/manifests/*` and `data/splits/*` require running `bash scripts/fetch_datasets.sh` + `generate-dataset` first.
6. **Unused Utilities:** `MetricsCalculator.wilsonInterval()` and `ChartGenerator.formatPctWithCi()` are implemented and unit-tested (`Test 30`), but Wilson CIs are not printed in CLI `evaluate`/`benchmark` report tables.

---

## 4. Test Suite Expansion & Maven Validation (`42 / 42` PASS)

### Added / Repaired Tests (`StegDetectTest.java`)
- **Fixed Test 4:** Pointed to tracked `data/raw/external/fruits.jpg`.
- **Test 33 (`testCliParserNegativeAndProfileValidation`):** Invalid commands, missing `<image>`, invalid `--profile bogus`, trailing args on `doctor`, valid `--profile strict --detectors rs,spa`.
- **Test 34 (`testLsbMatchingBoundariesAndRoiValidation`):** Pure `0`/`255` pixel clamping during `LSB Matching` + extraction verification + out-of-bounds ROI rejection.
- **Test 35 (`testJpegParserEdgeCasesAndJsteg`):** Guards `0xFF 0xE0 0x00 0x00` infinite loop, identifies `SOF9` unsupported arithmetic stream, and validates `JSteg` JPEG detection.
- **Test 36 (`testImageComparatorEdgeCases`):** Validates `psnrDb == INF` (`null` in JSON) on identical images and verifies `comparison_report.txt`/`comparison_summary.json` creation on dimension mismatch (`80×64` also exposed & fixed `[M-02]`).
- **Test 37 (`testAuditLogMidLineTruncation`):** Verifies truncated hash line returns `false` without `StringIndexOutOfBoundsException`.
- **Test 38 (`testCaseVerifierAntiBypass`):** Blocks deleted `deliverableHashes` bypass and forged `manifest` + `forensic_copy` swap.
- **Test 39 (`testDatasetZeroLeakageSplits`):** Verifies zero `sourceId` overlap across `train`, `val`, and `test` splits.
- **Test 40 (`testDatasetEvaluatorMissingFilesFailFast`):** Confirms fail-fast `IOException` when referenced manifest images are missing on disk.
- **Test 41 (`testJsonAndCsvEscaping`):** Validates JSON escaping for quotes/newlines and RFC-4180 CSV quoting + `corrupted_image.png` recording inside `batch`.
- **Test 42 (`testProfileAndDetectorFilter`):** Confirms `--detectors entropy` omits RS/SPA/WS anomalies deterministically.

### Post-Fix Maven Execution
- **Command:** `mvn clean package` (runs `surefire:test` then `shade:shade`)
- **Result:** `Tests run: 42, Failures: 0, Errors: 0, Skipped: 0` | `BUILD SUCCESS` (`target/stegdetect-1.0.0.jar`).

---

## 5. Post-Fix CLI & Benchmark Execution Results

All executions below were run directly from `/Users/slayer/ISFA` into isolated `/tmp/isfa_audit_demo` after the final code fixes:

| Command / Scenario | Exit | Key Observed Output |
| :--- | :---: | :--- |
| `--version` / `--help` / `doctor` / `list-detectors` | `0` | Java `26.0.1`, ImageIO `[PNG, JPG, TIFF, BMP, GIF, WBMP]`, `24 PNG images in data/raw/kodak`, 12 detectors listed |
| `analyze examples/demo_clean.png --full` | `0` | `NO_SIGNIFICANT_EVIDENCE` (SHA-256 preserved & verified; all 4 PNG visuals written) |
| `analyze examples/demo_stego_seq.png --full --detailed` | `0` | `HIGH_SUSPICION` (`RS max=20.9%`, `SPA max=18.9%`, `WS_avg=24.07%`, Progressive PoV, `13` origin windows / `4` B-blocks) |
| `analyze examples/demo_stego_tiny.png --full` | `0` | `NO_SIGNIFICANT_EVIDENCE` blindly (`~0.0024 bpp`), honest statistical floor |
| `compare demo_clean.png demo_stego_tiny.png` | `0` | `101 / 147,456` changed px (`0.0685%`), `178` `±1` LSB changes, `>1` Changes: `0`, `PSNR = 82.08 dB` |
| `analyze examples/demo_stego_roi.png --full --detailed` | `0` | `HIGH_SUSPICION` (`RS=13.2%`, `SPA=12.1%`, `WS=8.24%`, 3 G / 2 B spatial blocks) |
| `compare demo_clean.png demo_stego_roi.png` | `0` | `21,429 / 147,456` px (`14.5325%`), `36,615` `±1` changes, top 32×32 tiles at `(96,128)`–`(64,160)` (`PSNR = 58.95 dB`) |
| `analyze examples/demo_clean.jpg --full` | `0` | `NO_SIGNIFICANT_EVIDENCE` (`SOF0 Q~85`, `F5 beta=0.0000`, `AC L1=0.0429`) |
| `analyze examples/demo_stego_jsteg.jpg --full --detailed` | `0` | `HIGH_SUSPICION` (`JSteg p=0.0048`, `prog=0.9591`, `AC L1=0.0873`) |
| `analyze examples/demo_stego_f5.jpg --full --detailed` | `0` | `HIGH_SUSPICION` (`F5 beta=0.1898`, `AC L1=0.0704`) |
| `analyze examples/corrupted.png --full` | `2` | Clean `IIOException: I/O error reading PNG header!` (pre-decode check, no OOM) |
| `batch --input examples` | `0` | Records `corrupted.png -> CORRUPT`, triages 7 valid files, writes valid `batch_results.csv` (`9` rows) & `batch_summary.json` |
| `verify-case AUDIT_SEQ_PNG` | `0` | Audit Log Hash-Chain, Forensic Copy, Manifest vs Audit Hash, and all 3 deliverables -> **`PASS`** |
| `evaluate --dataset data/manifests/dataset_manifest.json` | `0` | `N=102`: Global `Acc=78.43%, Rec=81.25%, Spec=75.93%, ROC-AUC=0.711`; JPEG `100.0% (AUC=1.000)`; Kodak Real `Acc=72.9% (AUC=0.727)` |
| `benchmark --payload-sweep` (24 Real Kodak) | `0` | Clean Unseen `Rule Spec=80.0%` \| `SPAM+ML Spec=40.0%`; Seq `0.10` bpp `AUC=0.960`; Rand `0.10` bpp `AUC=0.770`; JPEG `AUC=1.000` |
| `benchmark --payload-sweep --raw <empty>` (12 Synthetic) | `0` | Smooth gradients give `Rule Spec=100%`, `Seq 0.01 bpp AUC=1.000`, while JPEG cal `Spec=0%` (divergent DCT stats) |

Programmatic checks via Python `json.load()` and `csv.reader()` confirmed **100% valid JSON and CSV syntax** across all generated outputs (`analysis_summary.json`, `case_manifest.json`, `batch_summary.json`, `comparison_summary.json`, `batch_results.csv`, and `dataset_manifest.csv`).
