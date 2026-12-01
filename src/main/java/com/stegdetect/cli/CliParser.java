package com.stegdetect.cli;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Command-line argument parser for ISFA StegDetect.
 *
 * Supported commands:
 *   analyze <image> [options]
 *   compare <original> <suspect> [options]
 *   batch --input <dir> [options]
 *   evaluate [--dataset <manifest.json>]
 *   benchmark [--payload-sweep] [--raw <dir>] [--output <dir>]
 *   generate-dataset [--output <dir>]
 *   list-detectors
 *   verify-case <caseDirOrId> [--output <baseDir>]
 *   doctor
 *   --help | --version
 */
public class CliParser {

    private String command;
    private Path imagePath;
    private Path suspectPath;
    private Path inputDirectory;
    private Path rawDirectory;
    private boolean fullAnalysis;
    private boolean detailedOutput;
    private boolean payloadSweep;
    private String detectorsFilter;
    private String profile = "balanced";
    private String caseId;
    private String examinerName;
    private Path outputDirectory;
    private Path manifestPath;
    private String verifyTarget;
    private boolean showHelp;
    private boolean showVersion;
    private String errorMessage;

    public boolean parse(String[] args) {
        fullAnalysis = false;
        detailedOutput = false;
        payloadSweep = false;
        detectorsFilter = null;
        profile = "balanced";
        caseId = "CASE-" + System.currentTimeMillis();
        examinerName = "Examiner";
        outputDirectory = Paths.get("results");
        manifestPath = null;
        imagePath = null;
        suspectPath = null;
        inputDirectory = null;
        rawDirectory = null;
        verifyTarget = null;
        showHelp = false;
        showVersion = false;
        errorMessage = null;

        List<String> argList = Arrays.asList(args);
        if (args.length == 0 || argList.contains("--help") || argList.contains("-h")) {
            showHelp = true;
            return true;
        }
        if (argList.contains("--version") || argList.contains("-v")) {
            showVersion = true;
            return true;
        }

        command = args[0].toLowerCase(Locale.ROOT);

        switch (command) {
            case "list-detectors":
            case "doctor":
                if (args.length > 1) {
                    errorMessage = "Unexpected arguments for command '" + command + "': " + args[1];
                    return false;
                }
                return true;

            case "evaluate":
                for (int i = 1; i < args.length; i++) {
                    if ("--dataset".equals(args[i]) && i + 1 < args.length) {
                        manifestPath = Paths.get(args[++i]);
                    } else if ("--output".equals(args[i]) && i + 1 < args.length) {
                        outputDirectory = Paths.get(args[++i]);
                    } else {
                        errorMessage = "Unknown evaluate option: " + args[i];
                        return false;
                    }
                }
                return true;

            case "generate-dataset":
                outputDirectory = Paths.get("data");
                for (int i = 1; i < args.length; i++) {
                    if ("--output".equals(args[i]) && i + 1 < args.length) {
                        outputDirectory = Paths.get(args[++i]);
                    } else {
                        errorMessage = "Unknown generate-dataset option: " + args[i];
                        return false;
                    }
                }
                return true;

            case "benchmark":
                outputDirectory = Paths.get("results/benchmark_sweep");
                for (int i = 1; i < args.length; i++) {
                    if ("--payload-sweep".equals(args[i])) {
                        payloadSweep = true;
                    } else if ("--raw".equals(args[i]) && i + 1 < args.length) {
                        rawDirectory = Paths.get(args[++i]);
                    } else if ("--output".equals(args[i]) && i + 1 < args.length) {
                        outputDirectory = Paths.get(args[++i]);
                    } else {
                        errorMessage = "Unknown benchmark option: " + args[i];
                        return false;
                    }
                }
                return true;

            case "compare":
                if (args.length < 3) {
                    errorMessage = "Usage: compare <original> <suspect> [--output <dir>]";
                    return false;
                }
                imagePath = Paths.get(args[1]);
                suspectPath = Paths.get(args[2]);
                outputDirectory = Paths.get("results/compare_" + System.currentTimeMillis());
                for (int i = 3; i < args.length; i++) {
                    if ("--output".equals(args[i]) && i + 1 < args.length) {
                        outputDirectory = Paths.get(args[++i]);
                    } else if ("--case".equals(args[i]) && i + 1 < args.length) {
                        caseId = args[++i];
                    } else {
                        errorMessage = "Unknown compare option: " + args[i];
                        return false;
                    }
                }
                return true;

            case "batch":
                outputDirectory = Paths.get("results/batch_" + System.currentTimeMillis());
                for (int i = 1; i < args.length; i++) {
                    if ("--input".equals(args[i]) && i + 1 < args.length) {
                        inputDirectory = Paths.get(args[++i]);
                    } else if ("--output".equals(args[i]) && i + 1 < args.length) {
                        outputDirectory = Paths.get(args[++i]);
                    } else if ("--full".equals(args[i])) {
                        fullAnalysis = true;
                    } else if ("--profile".equals(args[i]) && i + 1 < args.length) {
                        String p = args[++i].toLowerCase(Locale.ROOT);
                        if (!isValidProfile(p)) {
                            errorMessage = "Invalid profile '" + p + "'. Expected: balanced, strict, or sensitive";
                            return false;
                        }
                        profile = p;
                    } else {
                        errorMessage = "Unknown batch option: " + args[i];
                        return false;
                    }
                }
                if (inputDirectory == null) {
                    errorMessage = "batch requires --input <directory>";
                    return false;
                }
                return true;

            case "verify-case":
                if (args.length < 2) {
                    errorMessage = "Usage: verify-case <caseDirOrId> [--output <baseDir>]";
                    return false;
                }
                verifyTarget = args[1];
                for (int i = 2; i < args.length; i++) {
                    if ("--output".equals(args[i]) && i + 1 < args.length) {
                        outputDirectory = Paths.get(args[++i]);
                    } else {
                        errorMessage = "Unknown verify-case option: " + args[i];
                        return false;
                    }
                }
                return true;

            case "analyze":
                if (args.length < 2) {
                    errorMessage = "No image file specified. Usage: analyze <image> [options]";
                    return false;
                }
                imagePath = Paths.get(args[1]);
                for (int i = 2; i < args.length; i++) {
                    switch (args[i]) {
                        case "--full":
                            fullAnalysis = true;
                            break;
                        case "--detailed":
                            detailedOutput = true;
                            fullAnalysis = true;
                            break;
                        case "--detectors":
                            if (i + 1 < args.length) detectorsFilter = args[++i];
                            else { errorMessage = "--detectors requires a value"; return false; }
                            break;
                        case "--profile":
                            if (i + 1 < args.length) {
                                String p = args[++i].toLowerCase(Locale.ROOT);
                                if (!isValidProfile(p)) {
                                    errorMessage = "Invalid profile '" + p + "'. Expected: balanced, strict, or sensitive";
                                    return false;
                                }
                                profile = p;
                            } else { errorMessage = "--profile requires a value"; return false; }
                            break;
                        case "--case":
                            if (i + 1 < args.length) caseId = args[++i];
                            else { errorMessage = "--case requires a value"; return false; }
                            break;
                        case "--examiner":
                            if (i + 1 < args.length) examinerName = args[++i];
                            else { errorMessage = "--examiner requires a value"; return false; }
                            break;
                        case "--output":
                            if (i + 1 < args.length) outputDirectory = Paths.get(args[++i]);
                            else { errorMessage = "--output requires a value"; return false; }
                            break;
                        default:
                            errorMessage = "Unknown option: " + args[i];
                            return false;
                    }
                }
                return true;

            default:
                errorMessage = "Unknown command: " + command
                        + ". Supported: analyze, compare, batch, evaluate, benchmark, generate-dataset, list-detectors, verify-case, doctor";
                return false;
        }
    }

    public static String getHelpText() {
        return """
                ╔══════════════════════════════════════════════════════════════════╗
                ║       ISFA / StegDetect v2.0.0 — Image Steganalysis CLI         ║
                ║     Digital Forensics, Spatial & JPEG DCT Steganalysis Suite    ║
                ╚══════════════════════════════════════════════════════════════════╝

                USAGE:
                  java -jar target/stegdetect-1.0.0.jar <command> [options]

                COMMANDS:
                  analyze <image>         Perform forensic evidence acquisition & steganalysis
                  compare <orig> <susp>   Known-cover pixel/LSB/bit-plane difference comparison
                  batch --input <dir>     Triage a directory of images and export CSV/JSON
                  evaluate                Evaluate detectors against a dataset manifest JSON
                  benchmark               Run tiny-payload sweep (0.001..0.10 bpp) with clean controls
                  generate-dataset        Build real-photo + controlled synthetic benchmark dataset
                  list-detectors          List all spatial-domain and JPEG-domain detectors
                  verify-case <case>      Verify SHA-256 evidence copy, deliverables, and audit log chain
                  doctor                  Check Java runtime, ImageIO codecs, and dataset paths

                OPTIONS (for analyze):
                  --full                  Run complete spatial/JPEG steganalysis and generate artifacts
                  --detailed              Run --full plus detailed per-detector/per-region console output
                  --case <CASE_ID>        Set forensic case identifier (alphanumeric, -, _)
                  --examiner <NAME>       Set examiner name (default: "Examiner")
                  --output <DIR>          Output directory (default: results/)
                  --profile <NAME>        Detection profile: balanced (default), strict, sensitive
                  --detectors <LIST>      Comma-separated filter (e.g. pov,rs,spa,ws,windowed,jpeg)
                  --help, -h              Show this help message
                  --version, -v           Show version information
                """;
    }

    public static String getVersionText() {
        return "ISFA StegDetect v2.0.0 — Image Steganography Forensic Analyzer (CLI)";
    }

    public String getCommand() { return command; }
    public Path getImagePath() { return imagePath; }
    public Path getSuspectPath() { return suspectPath; }
    public Path getInputDirectory() { return inputDirectory; }
    public Path getRawDirectory() { return rawDirectory; }
    public boolean isFullAnalysis() { return fullAnalysis; }
    public boolean isDetailedOutput() { return detailedOutput; }
    public boolean isPayloadSweep() { return payloadSweep; }
    public String getDetectorsFilter() { return detectorsFilter; }
    public String getProfile() { return profile; }
    public String getCaseId() { return caseId; }
    public String getExaminerName() { return examinerName; }
    public Path getOutputDirectory() { return outputDirectory; }
    public Path getManifestPath() { return manifestPath; }
    public String getVerifyTarget() { return verifyTarget; }
    public boolean isShowHelp() { return showHelp; }
    public boolean isShowVersion() { return showVersion; }
    public String getErrorMessage() { return errorMessage; }

    private static boolean isValidProfile(String p) {
        return "balanced".equals(p) || "strict".equals(p) || "sensitive".equals(p)
                || "high-precision".equals(p) || "low-rate".equals(p);
    }
}
