package com.stegdetect.util;

/**
 * Mathematical and statistical utilities for steganalysis.
 * Provides accurate implementations of:
 * - Log-gamma function ln(Gamma(x)) using Lanczos approximation
 * - Upper and lower regularized incomplete gamma functions
 * - Chi-square cumulative distribution function and p-value (survival function)
 * - Standard normal CDF and z-score calculations
 */
public final class MathUtil {

    private MathUtil() {
        // Utility class
    }

    /** Lanczos coefficients for g = 7, n = 9 */
    private static final double[] LANCZOS_COEFFS = {
            0.99999999999980993,
            676.5203681218851,
            -1259.1392167224028,
            771.32342877765313,
            -176.61502916214059,
            12.507343278686905,
            -0.13857109526572012,
            9.9843695780195716e-6,
            1.5056327351493116e-7
    };

    /**
     * Computes the natural logarithm of the Gamma function, ln(Gamma(z)).
     * Uses the Lanczos approximation with high precision (relative error < 1e-13).
     *
     * @param z input value (must be > 0)
     * @return ln(Gamma(z))
     */
    public static double logGamma(double z) {
        if (z <= 0.0) {
            throw new IllegalArgumentException("Gamma is only defined for z > 0 in this context: " + z);
        }

        // Reflection formula for z < 0.5 if ever needed:
        if (z < 0.5) {
            return Math.log(Math.PI / Math.sin(Math.PI * z)) - logGamma(1.0 - z);
        }

        z -= 1.0;
        double base = z + 7.5;
        double sum = LANCZOS_COEFFS[0];
        for (int i = 1; i < LANCZOS_COEFFS.length; i++) {
            sum += LANCZOS_COEFFS[i] / (z + i);
        }

        double halfLn2Pi = 0.5 * Math.log(2.0 * Math.PI);
        return halfLn2Pi + (z + 0.5) * Math.log(base) - base + Math.log(sum);
    }

    /**
     * Regularized lower incomplete gamma function P(a, x) = gamma(a, x) / Gamma(a).
     * Computed via series expansion.
     */
    public static double lowerIncompleteGamma(double a, double x) {
        if (x <= 0.0) return 0.0;
        if (a <= 0.0) return 1.0;

        double sum = 1.0 / a;
        double term = sum;
        for (int n = 1; n < 1000; n++) {
            term *= x / (a + n);
            sum += term;
            if (Math.abs(term) < Math.abs(sum) * 1e-15) {
                break;
            }
        }
        return Math.exp(-x + a * Math.log(x) - logGamma(a)) * sum;
    }

    /**
     * Regularized upper incomplete gamma function Q(a, x) = Gamma(a, x) / Gamma(a).
     * Uses continued fraction representation (Legendre's method).
     *
     * @param a shape parameter (a > 0)
     * @param x integration lower limit (x >= 0)
     * @return Q(a, x)
     */
    public static double upperIncompleteGamma(double a, double x) {
        if (x <= 0.0) return 1.0;
        if (a <= 0.0) return 0.0;

        // For x < a + 1, use series via 1 - P(a, x) for numerical stability
        if (x < a + 1.0) {
            return Math.max(0.0, Math.min(1.0, 1.0 - lowerIncompleteGamma(a, x)));
        }

        // Continued fraction for x >= a + 1
        double b = x + 1.0 - a;
        double c = 1.0 / 1e-30;
        double d = 1.0 / b;
        double h = d;

        for (int i = 1; i <= 200; i++) {
            double an = -i * (i - a);
            b += 2.0;
            d = an * d + b;
            if (Math.abs(d) < 1e-30) d = 1e-30;
            c = b + an / c;
            if (Math.abs(c) < 1e-30) c = 1e-30;
            d = 1.0 / d;
            double del = d * c;
            h *= del;
            if (Math.abs(del - 1.0) < 1e-15) {
                break;
            }
        }

        double result = Math.exp(-x + a * Math.log(x) - logGamma(a)) * h;
        return Math.max(0.0, Math.min(1.0, result));
    }

    /**
     * Computes the p-value for a Chi-Square test: P(X >= chiSquare) under df degrees of freedom.
     * This is the survival function Q(df/2, chiSquare/2).
     *
     * In the context of Westfeld & Pfitzmann Pairs of Values (PoV) analysis:
     * - Under the hypothesis of LSB steganography, pairs of values are uniformly distributed,
     *   so chiSquare is small, and p-value is close to 1.0.
     * - Under the hypothesis of an unmodified natural image, pair frequencies naturally differ,
     *   producing a large chiSquare and p-value close to 0.0.
     *
     * @param chiSquare the computed chi-square test statistic (chiSquare >= 0)
     * @param df degrees of freedom (df >= 1)
     * @return p-value in [0.0, 1.0]
     */
    public static double chiSquarePValue(double chiSquare, int df) {
        if (chiSquare <= 0.0 || df <= 0) {
            return 1.0;
        }
        return upperIncompleteGamma(df / 2.0, chiSquare / 2.0);
    }

    /**
     * Computes standard normal cumulative distribution function Phi(z).
     */
    public static double standardNormalCdf(double z) {
        return 0.5 * (1.0 + erf(z / Math.sqrt(2.0)));
    }

    /**
     * Approximation of error function erf(x).
     */
    public static double erf(double x) {
        // Abramowitz and Stegun approximation formula 7.1.26
        double sign = (x >= 0) ? 1.0 : -1.0;
        x = Math.abs(x);
        double t = 1.0 / (1.0 + 0.3275911 * x);
        double y = 1.0 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-x * x);
        return sign * y;
    }
}

