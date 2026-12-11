# Plain interpolation for the floor steps of multi-precision sign

This note covers multi-precision sign evaluation with CKKS functional bootstrapping: AKP25 (ePrint 2024/1623), Algorithms 2 and 3. Each floor step does four things:

1. It extracts the lowest digit modulo p.
2. It evaluates `x mod p` with functional bootstrapping (FBT).
3. It subtracts the result.
4. It switches the modulus from Q to Q/p.

The last step evaluates the step function `(x mod p) >= p/2`.

All lookup tables (LUTs) currently use first-order trigonometric Hermite interpolation (degree p − 1). This note tests a cheaper interpolation for the floor steps.

## Idea

The modulus switch at the end of a floor step divides by p. An error of δ in a floor output therefore becomes δ/p in the next input. Floor outputs need not be noise-cleaned, so the Hermite condition can be dropped:

- **Floor steps:** use plain trigonometric interpolation of `x mod p`. It has degree p/2 instead of p − 1, which means fewer non-scalar multiplications and one level less.
- **Step function:** keep Hermite, because its error is not divided away.

## Files

| File | Contents |
|---|---|
| `multiprecision-sign-plain-interp.cpp` | Encrypted probe. It runs the full sign algorithm and reports, per step, the measured phase error (in plaintext units) at the input and output of each LUT. Mode 0: all Hermite. Mode 1: plain floors, Hermite step. Mode 2: plain floors, plain step. Noise can be injected into the input. Built with `-DBUILD_EXTRAS=ON`. |
| `multiprecision-sign-plain-interp.py` | Plaintext analysis: derivatives at the nodes, exact noise transfer per step, and properties of the step LUT. |

## The plain interpolant

The coefficients follow the convention of `GetHermiteTrigCoefficients`, with f(x) = 2 Re Σ c_k z^k and z = e^{2πix/p}. Let G_k be the DFT of f. Then:

- c_0 = G_0 / 2p
- c_k = G_k / p for 1 ≤ k < p/2
- c_{p/2} = G_{p/2} / 2p

This is AKP25 equation (5) without the Fejér weights (1 − k/p). It is the same as the conjugate-folded Lagrange interpolant of BKSS24 (ePrint 2024/1637, Section 3.2). The trinomial-cleaning variant in BKSS24 Section 3.3 has degree p − 1, the same as Hermite.

The Nyquist term c_{p/2} is required. Without it, the interpolant misses the nodes by 1/2.

The coefficient vector goes directly into `EvalFBTSetup` and `EvalFBT`. The polynomial degree and powers are derived from the vector's length, so the library needs no change.

## Analysis (plaintext)

### Derivative at the nodes

With plain interpolation, the largest derivative |g'| at the nodes approaches (ln 2)·p:

| p | max \|g'\| |
|---|---|
| 16 | 0.627p |
| 256 | 0.689p |

The first-order noise transfer of one floor step is max |1 − g'| / p. It equals 0.690 at p = 16 and 0.693 at p = 256, which confirms the estimate of about 0.7. For Hermite (g' = 0) it is 1/p.

### Exact worst-case transfer

The exact transfer per floor step is e_next = max_j |e − (g(j + e) − j)| / p. The table gives e_next / e_in:

| e_in | Hermite, p=16 | plain, p=16 | Hermite, p=256 | plain, p=256 |
|---|---|---|---|---|
| 2^-12 | 0.063 | 0.690 | 0.004 | 0.693 |
| 2^-5 | 0.116 | 0.716 | 0.058 | 0.719 |
| 0.125 | 0.294 | 0.789 | 0.242 | 0.791 |
| 0.25 | 0.554 | 0.876 | 0.518 | 0.878 |
| 0.4 | 0.847 | 0.960 | 0.834 | 0.960 |
| 0.49 | 0.987 | 0.997 | 0.986 | 0.997 |

The transfer is below 1 for every |e| < 1/2, so the chain of floor steps cannot fail.

The plain floors do not clean noise up, though. After s floor steps, noise in the input is still present at about 0.69^s of its size. With Hermite, about p^-s of it remains. The noise-injection results below show what this does to the final step.

### Centred digits

Centred digits do not reduce the derivative. The centred sawtooth is a shift of the uncentred one, so the set of node derivatives is the same. Centring only shrinks the largest coefficient, by a factor of about 1.6: from 63.8 to 40.7 at p = 256.

### Step LUT

A plain step function is not ruled out for clean inputs. Its largest derivative at the nodes is 0.69 (one unit jump, no factor p), so its output error is about 0.69 · e_in.

At p = 256, the plain step has degree 127 (after trimming a zero Nyquist term) and only odd coefficients: 65 nonzero ones.

### Depth

`GetMultiplicativeDepthByCoeffVector(·, true)` gives:

| p | Hermite | plain |
|---|---|---|
| 16 | degree 15, depth 5 | degree 8, depth 4 |
| 256 | degree 255, depth 9 | degree 128, depth 8 |

The context depth comes from the deepest LUT, so the saved level does not shorten the modulus chain while the step stays Hermite. A shallower LUT gets its spare level dropped before SlotsToCoeffs through the `levelToReduce` argument of `EvalFBT`. So with plain floors and a Hermite step, the floors save Paterson–Stockmeyer work but no level. The level is saved only if the step is plain as well.

## Results (encrypted)

### Setup

- Scaling: FIXEDMANUAL
- Secret key: HYBRID_TERNARY
- dnum = 3
- lvlBudget = {3, 3}
- Security: HEStd_NotSet
- Order 1
- 16 threads (WSL2)

### Timing at N = 2^16, full packing (65536 slots)

Each time is the mean of 2 runs; t_floor and t_step are times per step.

| Configuration | Mode | Depth | t_floor | t_step | Total | Final error | Noise at last floor input |
|---|---|---|---|---|---|---|---|
| 32-bit sign, 8-bit digits | Hermite | 23 | 11.1 s | 12.6 s | 45.9 s | 2^-6.83 | 2^-7.04 |
| | plain floors | 23 | 8.9 s | 10.8 s | 37.6 s (−18%) | 2^-6.83 | 2^-6.75 |
| | all plain | 22 | 8.8 s | 8.4 s | 35.0 s (−24%) | 2^-6.77 | 2^-6.75 |
| 12-bit sign, 4-bit digits | Hermite | 19 | 5.3 s | 5.4 s | 16.1 s | 2^-8.67 | 2^-8.85 |
| | plain floors | 19 | 5.2 s | 5.3 s | 15.8 s (−2%) | 2^-8.66 | 2^-8.01 |
| | all plain | 18 | 4.9 s | 4.6 s | 14.3 s (−11%) | 2^-7.5 | 2^-8.04 |

The parameters were:

- 32/8: Q = 2^71, q = 2^47, scaleTHI = 256, scaleStepTHI = 32, initial modulus 2^80.
- 12/4: Q = 2^48, q = 2^40, scaleTHI = 32, scaleStepTHI = 8.

All 65536 slots were correct in every run.

In "plain floors" mode, the step at 32/8 is faster than in "Hermite" mode (10.8 s instead of 12.6 s). Both runs use the same depth-9 Hermite LUT, so this difference is noise in the measurement. Only the floor-step times are directly comparable.

### Robustness to input noise

N = 2048, 1024 slots, seed 3. Uniform noise in [−a, a] plaintext units was injected into the input. Final error (all slots correct in every run):

| Injected a | 12/4 Hermite | 12/4 plain floors | 12/4 all plain | 32/8 Hermite | 32/8 plain floors | 32/8 all plain |
|---|---|---|---|---|---|---|
| 0 | 2^-13.4 | 2^-13.3 | 2^-12.9 | | | |
| 0.125 | 2^-13.3 | 2^-8.1 | 2^-4.9 | 2^-10.5 | 2^-10.3 | 2^-6.2 |
| 0.25 | 2^-11.1 | 2^-5.6 | 2^-3.6 | 2^-10.5 | 2^-8.1 | 2^-4.9 |
| 0.4 | 2^-6.5 | 2^-3.7 | 2^-2.6 | 2^-10.5 | 2^-6.2 | 2^-3.9 |

With Hermite floors, input noise is removed before it reaches the step; at 32/8 the final error does not depend on it at all. With plain floors, the step sees about 0.69^s of the input noise (s = number of floor steps). A Hermite step still contracts that noise, but less strongly the larger it is. A plain step passes about 0.69 of it to the output.

## Failure probability

The final errors in the tables above are the largest error over all slots (1024 or 65536). They are not failure probabilities. A slot fails only when an error reaches 1/2: in a floor step this reads the wrong digit, and in the step function it rounds the output to the wrong bit. The question is how likely that event is, not how large the typical error gets.

### When a stage can fail

Each stage fails only if its input error reaches about 1/2.

- **Floor steps.** Both interpolants shrink the error, and 1/2 is a fixed point of both. Near 1/2 they behave almost alike: at e = 0.49 the plain floor passes on 0.997 of the error and Hermite 0.986 (table above). A later floor step can only fail if an earlier input was already within a few hundredths of 1/2.
- **Step function.** Worst-case output error for an input error e (section 4 of the script):

  | e | 0.1 | 0.2 | 0.3 | 0.4 | 0.45 | 0.49 |
  |---|---|---|---|---|---|---|
  | Hermite step | 0.019 | 0.080 | 0.188 | 0.333 | 0.415 | 0.483 |
  | plain step | 0.077 | 0.169 | 0.272 | 0.384 | 0.442 | 0.488 |

  The plain step's output stays below 1/2 whenever its input does, as Hermite's does.

So a slot fails only if the noise that each FBT adds pushes an error across 1/2. That added noise comes from the CKKS approximation, the modulus switch and the conversions.

### Fresh inputs

At 32/8 and N = 2^16, the largest error at a floor input was 2^-6.75 with plain floors and 2^-7.04 with Hermite, over 65536 slots. The input itself contributes only about 2^-11, so this is the noise added per stage. If that noise is roughly Gaussian, its standard deviation is about 2^-9: the largest of 65536 samples lies about 4.7 standard deviations out. The threshold 1/2 is then about 250 standard deviations away, for plain and Hermite alike. The resulting failure probability is far below 2^-40.

### Noisy inputs

The noise added per stage is the same as for fresh inputs, about 2^-9. What changes is how close to 1/2 the propagated input error sits.

- **Bounded input noise.** In the ±0.4 runs, all plain ends at 0.165 (12/4). That is about 0.33 below 1/2, or about 150 standard deviations of the added noise. The larger final error costs output precision, not correctness.
- **Input noise with a tail.** Suppose the input comes from a previous computation whose own error reaches 1/2 with some probability ε. The first floor step reads the digit the same way whether its LUT is plain or Hermite, so ε is a floor for both versions. Later stages can fail only through the narrow band of input errors just below 1/2 that the floors carry through almost unchanged. That band is a few hundredths wide for both interpolants and slightly wider for plain. Even in the worst case, a union bound over the s + 1 stages bounds the total by about (s + 1)·ε, which is about 2 bits at 32/8 (s = 3).

### Caveats

- The standard deviation of 2^-9 is estimated from the largest of 65536 samples, assuming Gaussian noise. A claim of 2^-40 needs the noise variance derived from the parameters, as a failure-probability estimator does, not measured maxima.
- With all plain, about 0.69^(s+1) of the input error stays in the 0/1 output. If that output is used further in CKKS without rounding, it is a noisier bit than with Hermite, which cleans the error.

## Conclusions

1. **Noise transfer:** the transfer of about 0.7 per floor step is confirmed, at (ln 2)·p / p. The floor chain is a contraction for |e| < 1/2.
2. **Centred digits** do not lower the transfer.
3. **Plain floors with a Hermite step** save about 20% per floor step at p = 256: −18% end-to-end for 32-bit sign with 8-bit digits. At p = 16 they save nothing measurable. No level is saved, because the Hermite step sets the context depth.
4. **Plain floors with a plain step** save one level and 24% (p = 256) or 11% (p = 16) on fresh inputs, with the same correctness.
5. **The cost is precision with noisy inputs, not failure probability.** With plain floors, input noise is no longer cleaned and reaches the step, so the final error grows with the input noise. The failure probability is still dominated by the chance that the input error itself reaches 1/2, as with Hermite (see "Failure probability"). This matters when the sign input comes from a previous computation, not a fresh encryption.

## Possible follow-ups

- Add a plain-coefficient helper to `hermite.cpp`, and let `MultiPrecisionSign` in `functional-bootstrapping-ckks.cpp` choose the interpolation for each step. Its level-dropping logic would need to handle either LUT being the deeper one.
- Keep the Hermite step, but run the floor FBTs one tower shorter by dropping the spare level before CoeffsToSlots instead of before SlotsToCoeffs. The current API does not support this.
- Exploit the odd-only structure of the plain step: 65 of 128 coefficients are nonzero.
- Use Hermite for the first floor step only. That cleans input noise once, and the remaining floors can then be plain. The Hermite floor would set the depth again, so this keeps the speed-up of the other floors but not the saved level.
