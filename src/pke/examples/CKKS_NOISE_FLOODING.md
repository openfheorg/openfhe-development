# Static Estimation
Here we describe static noise estimation in FHE and how it relates
to noise flooding. We focus on CKKS, but the same applies to
threshold decryption in [threshold FHE](https://link.springer.com/chapter/10.1007/978-3-642-29011-4_29).

# Li and Micciancio's CKKS attack
[Li and Micciancio](https://link.springer.com/chapter/10.1007/978-3-030-77870-5_23) showed that
approximate FHE schemes (e.g., CKKS) can leak information about the secret key.
In short, CKKS decryptions give
direct access to the secret key given a ciphertext and a decryption
since the user gets $\mathsf{ct} = (as + m + e, -a)$ and its decryption is $m+e$.
Therefore, we can recover the secret $s$ given the above and we should
always think of the RLWE ciphertext error as part of the secret key.

# Solution: Noise Flooding
One solution to the above issue is to change the decryption algorithm
in CKKS to add [additional error to the output](https://link.springer.com/chapter/10.1007/978-3-031-15802-5_20). That is, given a
CKKS ciphertext $\mathsf{ct} = (c_0, c_1)$, decryption is a \emph{randomized}
procedure given as $$\mathsf{Dec}(\mathsf{ct}): \text{ Sample } z \gets D_{R, \sigma}.\text{ Return } c_0 + c_1s + z \pmod q$$
where $D_{R, \sigma}$ is a discrete gaussian over the polynomial ring,
represented in its coefficient form, and
$\sigma$ is a standard deviation set by a security level
and the noise estimate. If we want $s>0$ bits of statistical
security, then the standard deviation is
$$\sigma = \sqrt{12\tau}2^{s/2}\mathsf{ct}.t$$
where $\tau$ is the number of adversarial queries the application
is expecting and $\mathsf{ct}.t$ is the ciphertext error estimate (described below).
For the statistical security parameter $s$, one would want this to be
at least $30$, which would bound any (potentially inefficient)
adversary's success probability to at most $2^{-30}$, or about one in
a billion [^1].
Note that this is the same as "noise-smudging" in [threshold FHE](https://link.springer.com/chapter/10.1007/978-3-642-29011-4_29) but has a much
tighter analysis.

# Static Noise Estimation
Notice that the number of queries $\tau$ and the statistical security $s$
in the equation for $\sigma$ are determined by the application or user.
However, the ciphertext noise bound is difficult to determine before
the homomorphic computation is performed. This is because CKKS noise
growth depends on the input message as soon as the computation
involves a multiplication.

# Noise Flooding and Static Estimation in OpenFHE
OpenFHE enables the user to do the following for static estimation, i.e.
determining a good bound for $\mathsf{ct}.t$.
1. It first runs the computation on a fresh secret key-public key
pair, independent of the user's key pair, and a message determined
by the user. Here, the user can use the actual message or a
message picked from a suitable set of messages (representing
real data the homomorphic computation is supposed to be computed on).
2. OpenFHE estimates the error in the computation by measuring
the noise/precision-loss in the imaginary slots of the decrypted
plaintext. [Costache et al.](https://eprint.iacr.org/2022/162) argue that this method accurately estimates noise growth in
FHE according to their heuristics and experiments. It also
has long been used in PALISADE. Note, this means that
OpenFHE only supports real number arithmetic in CKKS.
The parameter $\mathsf{ct}.t$ is now set according to this estimate.
We call this step the
$\mathsf{EXEC}\textunderscore\mathsf{NOISE}\textunderscore\mathsf{ESTIMATION}$ execution mode.
3. Finally, OpenFHE runs the actual computation, with the
users ciphertexts under her secret key, and applies
noise flooding with discrete gaussian noise with
standard deviation $\sigma = \sqrt{12\tau}2^{s/2}\mathsf{ct}.t$.
We call this mode $\mathsf{EXEC}\textunderscore\mathsf{EVALUATION}$.

The code for this procedure is in
  src/examples/pke/ckks-noise-flooding.cpp
in OpenFHE.
For leveled computations, the code allows for the user to run the
static estimation using 64-bit CKKS and the actual computation in 128-bit CKKS.

# Modulus Sizes and Precision
The flooding noise is added to the coefficients of the decrypted polynomial, and
decoding a plaintext of $n$ slots multiplies its standard deviation by $\sqrt{2n}$,
which is $\sqrt{N}$ for a fully packed plaintext, where $N$ is the ring dimension.
For a scaling modulus of $p$ bits, the error of a decrypted value has a standard
deviation of about $2^{-b}$ with
$$b = p - \log_2 \sigma - \tfrac{1}{2} \log_2 (2n), \qquad \log_2 \sigma = \tfrac{s}{2} + \log_2 \sqrt{12\tau} + \mathsf{noiseEstimate},$$
i.e., $b$ bits of precision remain. Here $\mathsf{noiseEstimate}$ is the value that
`GetLogError` returns in the $\mathsf{EXEC}\textunderscore\mathsf{NOISE}\textunderscore\mathsf{ESTIMATION}$
run: the base-2 logarithm of the standard deviation of the error in a coefficient of the
decrypted polynomial, minus $\tfrac{1}{2}$.

With NATIVE_SIZE=64, both execution modes use the scaling modulus size and the first
modulus size set by the user, so the two cryptocontexts have the same moduli, and the
same ring dimension when it is derived from the security level. Earlier versions replaced
both sizes with 59 and 60 bits in the $\mathsf{EXEC}\textunderscore\mathsf{EVALUATION}$
mode; set these sizes explicitly to keep that precision. In the
$\mathsf{EXEC}\textunderscore\mathsf{EVALUATION}$ mode, the generation of the cryptocontext
throws an exception if $b < 3$ for a plaintext with as many slots as the batch size, and
decryption throws an exception if $b < 3$ for the number of slots of the ciphertext, which
may differ from the batch size. The first modulus has to hold the scaled result: for a
result at the last level, a 59-bit scaling modulus under a 60-bit first modulus wraps
around as soon as the slot values average 1 or more in magnitude, while 50 and 60 bits
leave 9 more bits for the magnitude at the cost of 9 bits of precision. Composite
scaling provides scaling moduli above 60 bits.

With NATIVE_SIZE=128, the $\mathsf{EXEC}\textunderscore\mathsf{EVALUATION}$ mode replaces
both sizes: the scaling modulus size is set to
$\mathsf{desiredPrecision} + \log_2 \sigma + \tfrac{1}{2} \log_2 N$ and the first modulus
is 11 bits larger. These sizes depend on the ring dimension, so the ring dimension has
to be set explicitly, to the ring dimension of the
$\mathsf{EXEC}\textunderscore\mathsf{NOISE}\textunderscore\mathsf{ESTIMATION}$ run.

In every decryption noise mode, decoding also estimates the precision from the decrypted
values and throws an exception if less than 3 bits remain. The flooding noise is limited
to a standard deviation of $2^{59}$.

In threshold decryption every party adds flooding noise with standard deviation $\sigma$
to its decryption share. The result of $k$ parties therefore carries noise with standard
deviation $\sqrt{k}\sigma$ and has $\tfrac{1}{2} \log_2 k$ fewer bits of precision. The
number of parties is not a parameter of the CKKS cryptocontext, so the check at the
generation of the cryptocontext does not include this term. With NATIVE_SIZE=64, the
fusion of the decryption shares includes it and throws an exception if less than 3 bits
of precision remain for the $k$ shares.

# Ciphertexts with a Pending Rescale
The flooding noise $z$ is added to the decrypted polynomial before decoding, and
its standard deviation $\sigma$ is calibrated for a result that is decoded by
dividing by a single scaling factor $\Delta$. A ciphertext that carries a pending
rescale (noise scaling degree 2), such as the direct output of a multiplication,
is decoded by dividing by $\Delta^2$, which would shrink the flooding noise by
another factor of $\Delta$ and leave the decryption effectively unflooded. For this
reason, decryption in $\mathsf{NOISE}\textunderscore\mathsf{FLOODING}\textunderscore\mathsf{DECRYPT}$
mode computes $b = c_0 + c_1 \cdot s$ for such a ciphertext, rescales this polynomial
to noise scaling degree 1, $b' = \lfloor b / q_\ell \rceil$, and only then adds the
flooding noise. The rescaled result has one RNS limb less per pending rescale (several
for composite scaling), so a computation whose result still carries pending rescales
must leave that many levels available for decryption; otherwise decryption throws.
The decrypted plaintext reports the level, scaling factor and noise scaling degree
of the rescaled result. Threshold decryption does the same for every decryption
share, also in $\mathsf{FIXED}\textunderscore\mathsf{NOISE}\textunderscore\mathsf{DECRYPT}$
mode, where each share carries a fixed smudging noise that is likewise calibrated
for noise scaling degree 1. Each party rounds its own share, which changes the sum
of the shares by at most half the number of parties per coefficient.

Rescaling the decrypted polynomial rounds each coefficient once, so it adds an error
of at most $1/2$ per coefficient that does not depend on the secret key. (Rescaling
the ciphertext before decryption would instead add the rounding error of $c_1$
multiplied by $s$, which dominates the noise of the result when the encrypted values
are small.) The same rescale is applied in the
$\mathsf{EXEC}\textunderscore\mathsf{NOISE}\textunderscore\mathsf{ESTIMATION}$
mode, so the estimate $\mathsf{ct}.t$ is measured for the result that is actually
flooded.

[^1]:The formula for $\sigma$ in Corollary 2 of [the state of the art in noise flooding security](https://link.springer.com/chapter/10.1007/978-3-031-15802-5_20) has an incorrect $\sqrt{2n}$ factor since the indistinguishablility game is played over the coefficient embedding.
