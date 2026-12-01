# ISFA / StegDetect — Live Panel Demonstration Runbook

> **Estimated Presentation Time:** 6–8 minutes | **Working Directory:** `/Users/slayer/ISFA`  
> **All 11 steps below were executed and validated against `examples/` (`target/stegdetect-1.0.0.jar`).**

---

## Pre-Session Clean Workspace Setup

Run once right before starting the screen-share/projector:

```bash
cd /Users/slayer/ISFA
rm -rf /tmp/isfa_panel && mkdir -p /tmp/isfa_panel
```

---

## Live 11-Step Sequence

### 1. Environment Readiness Verification
```bash
java -jar target/stegdetect-1.0.0.jar doctor
```
- **Demonstrates:** Java 21+ runtime (`26.0.1`), native ImageIO codecs (`PNG`, `JPG`, `TIFF`, `BMP`), Apache Commons Imaging loaded, and `24 PNG images in data/raw/kodak` present.
- **Point out to Panel:** Real Kodak photographic corpus on disk rather than purely synthetic toys.

### 2. Build & 42-Test Suite Execution
```bash
mvn test
```
- **Demonstrates:** Live JUnit 5 automated suite passing **`42 / 42` (`Failures: 0, Errors: 0, Skipped: 0`)** covering PoV/RS/SPA/WS/JPEG DCT math invariants, malformed JPEG loop prevention, and tamper verification.
- *(Tip: If short on panel time, run `mvn test` right before walking in and show `target/surefire-reports/` or keep the terminal output ready.)*

### 3. CLI Help & Detector Inventory
```bash
java -jar target/stegdetect-1.0.0.jar --help
java -jar target/stegdetect-1.0.0.jar list-detectors
```
- **Demonstrates:** Full CLI command surface (`analyze`, `compare`, `batch`, `evaluate`, `benchmark`, `generate-dataset`, `verify-case`, `doctor`) and 12 registered detectors across Spatial, JPEG DCT, and Known-Cover domains.

### 4. Clean Real Photograph Control (`examples/demo_clean.png`)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_clean.png --full --case PANEL_CLEAN --output /tmp/isfa_panel
```
- **Demonstrates:** True negative calibration on a genuine 384×384 Kodak crop.
- **Show Panel:** `Hash integrity verified: PASS` and `Overall Assessment : NO_SIGNIFICANT_EVIDENCE`.

### 5. Sequential Stego PNG Analysis (`examples/demo_stego_seq.png`)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_seq.png --full --detailed --case PANEL_SEQ --output /tmp/isfa_panel
```
- **Demonstrates:** Multi-detector consensus on 12 KB sequential LSB embedding.
- **Show Panel:** `Overall Assessment : HIGH_SUSPICION`, RS `20.9%`, SPA `18.9%`, WS `24.07%`, Progressive PoV prefix signature (`~15%`), and Windowed `13` origin windows / `4` Blue spatial blocks.

### 6. Tiny-Payload Honest Blind Limit (`examples/demo_stego_tiny.png`)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_tiny.png --full --case PANEL_TINY --output /tmp/isfa_panel
```
- **Demonstrates:** Scientific honesty at ~`0.0024` bpp (`40` bytes hidden in `147,456` pixels).
- **Show Panel:** `Overall Assessment : NO_SIGNIFICANT_EVIDENCE`—explaining that a 40-byte payload falls under the blind noise floor.

### 7. Known-Cover Forensic Rescue (`compare` on Tiny & ROI Stego)
```bash
java -jar target/stegdetect-1.0.0.jar compare examples/demo_clean.png examples/demo_stego_tiny.png --output /tmp/isfa_panel/cmp_tiny
java -jar target/stegdetect-1.0.0.jar compare examples/demo_clean.png examples/demo_stego_roi.png --output /tmp/isfa_panel/cmp_roi
```
- **Demonstrates:** When a reference cover exists, `compare` recovers what blind stats miss.
- **Show Panel:**
  - `cmp_tiny`: `Changed Pixels : 101 / 147,456 (0.0685%)`, `+/-1 Changes : 178 | >1 Changes: 0`, `PSNR: 82.08 dB`.
  - `cmp_roi`: Pinpoints exact top `32×32` coordinates `(96,128)`, `(160,96)`, `(96,64)` (`+/-1 Changes : 36,615`, `PSNR: 58.95 dB`). *(Also note blind `analyze examples/demo_stego_roi.png --full` detects it as `HIGH_SUSPICION` via 2D spatial blocks.)*

### 8. JPEG Transform-Domain Steganalysis (`Clean` vs `JSteg` vs `F5_SIM`)
```bash
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_clean.jpg --full --case PANEL_JPG_CLEAN --output /tmp/isfa_panel
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_jsteg.jpg --full --detailed --case PANEL_JPG_JSTEG --output /tmp/isfa_panel
java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_f5.jpg --full --detailed --case PANEL_JPG_F5 --output /tmp/isfa_panel
```
- **Demonstrates:** Pure-Java `SOF0` quantized DCT extraction (`Q~85`) + 4×4 cropped Q-table calibration without external binaries.
- **Show Panel:**
  - `demo_clean.jpg` → `NO_SIGNIFICANT_EVIDENCE` (`AC L1=0.0429`, `F5 beta=0.0000`).
  - `demo_stego_jsteg.jpg` → `HIGH_SUSPICION` (`prog=0.9591`, `AC L1=0.0873`).
  - `demo_stego_f5.jpg` → `HIGH_SUSPICION` (`F5 beta=0.1898`, `AC L1=0.0704`).

### 9. Chain-of-Custody Verification & Live Tamper Proof
```bash
java -jar target/stegdetect-1.0.0.jar verify-case /tmp/isfa_panel/PANEL_SEQ
```
- **Show Panel:** `Audit Log Hash-Chain : PASS`, `Evidence Forensic Copy: PASS`, `Manifest vs Audit Hash: PASS`, all deliverables `PASS`, `OVERALL CASE VERIFICATION: PASS`.
- **Optional 10-Second Live Tamper Proof:**
  ```bash
  echo "TAMPERED" >> /tmp/isfa_panel/PANEL_SEQ/forensic_report.txt
  java -jar target/stegdetect-1.0.0.jar verify-case /tmp/isfa_panel/PANEL_SEQ
  ```
  *Expected Output:* `Deliverable forensic_report.txt : FAIL (HASH MISMATCH)` and `OVERALL CASE VERIFICATION: FAIL` (Exit Code `3`).

### 10. Multi-File Batch Triage With Corrupted Input Tolerance
```bash
java -jar target/stegdetect-1.0.0.jar batch --input examples --output /tmp/isfa_panel/batch
cat /tmp/isfa_panel/batch/batch_results.csv
```
- **Demonstrates:** `examples/corrupted.png` fails header check (`CORRUPT` in CSV & JSON) **without** crashing the pipeline; all 7 valid files (`PNG` + `JPEG`) triage cleanly and write `batch_results.csv` + `batch_summary.json`.

### 11. Inspect Generated Visuals & Structured Reports
Open these files directly after Steps 5 & 7:
- **HTML Dashboard:** `open /tmp/isfa_panel/PANEL_SEQ/forensic_report.html` *(shows badge, metrics, `lsb_plane.png`, `histogram.png`, `anomaly_heatmap.png`, `residual_map.png`)*
- **ROI Visual Diff:** `open /tmp/isfa_panel/cmp_roi/lsb_diff_map.png`
- **Text / JSON / Manifests:** `/tmp/isfa_panel/PANEL_SEQ/forensic_report.txt`, `analysis_summary.json`, `case_manifest.json`, `audit_log.txt`, and `/tmp/isfa_panel/batch/batch_summary.json`.
- **Pre-Computed Benchmark Report:** `cat data/manifests/evaluation_results.txt` *(evaluated over `N=102` images)* or run live sweep if time permits (`java -jar target/stegdetect-1.0.0.jar benchmark --payload-sweep --output /tmp/isfa_panel/bench`, ~25–35s).

---

## Fast Fallback Sequence (If Time Is Tight or `target/` Needs Rebuilding)

1. Rebuild offline without touching external network: `mvn package -DskipTests` (or `mvn test` if 5s available).
2. Run a 3-command 30-second minimal proof:
   ```bash
   java -jar target/stegdetect-1.0.0.jar batch --input examples --output /tmp/isfa_panel/fast_batch
   java -jar target/stegdetect-1.0.0.jar analyze examples/demo_stego_seq.png --full --case FAST_SEQ --output /tmp/isfa_panel
   java -jar target/stegdetect-1.0.0.jar verify-case /tmp/isfa_panel/FAST_SEQ
   ```
3. Clean up after presentation: `rm -rf /tmp/isfa_panel`
