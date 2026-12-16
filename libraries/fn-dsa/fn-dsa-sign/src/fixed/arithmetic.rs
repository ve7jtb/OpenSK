use super::{signed, Error};

// Long division of |x| << 64 without a 192-bit temporary. Before each
// shift r < d <= 2^127, so the next dividend digit fits exactly.
pub(super) fn div(x: i128, y: i128) -> Result<i128, Error> {
    if y == 0 {
        return Err(Error::DivisionByZero);
    }
    let d = y.unsigned_abs();
    let mut digits = x.unsigned_abs();
    let (mut q, mut r) = (0u128, 0u128);
    for _ in 0..192 {
        r = (r << 1) | (digits >> 127);
        digits <<= 1;
        if q >> 127 != 0 {
            return Err(Error::Overflow);
        }
        q <<= 1;
        if r >= d {
            r -= d;
            q |= 1;
        }
    }
    let up = r > d - r || (r == d - r && q & 1 != 0);
    signed(
        q.checked_add(u128::from(up)).ok_or(Error::Overflow)?,
        (x ^ y) < 0,
    )
}

// Base-four restoring square root of x << 64. After 96 pairs q is
// floor(sqrt(x << 64)). Round up iff the integer remainder exceeds q.
pub(super) fn sqrt(x: i128) -> Result<i128, Error> {
    let mut digits = u128::try_from(x).map_err(|_| Error::NegativeRoot)?;
    let (mut q, mut r) = (0u128, 0u128);
    for _ in 0..96 {
        r = (r << 2) | (digits >> 126);
        digits <<= 2;
        let trial = (q << 2) | 1;
        q <<= 1;
        #[cfg(feature = "experimental_timing")]
        {
            // Both operands are below 2^99 throughout the 96 steps.
            // Underflow therefore sets bit 127 exactly on rejection.
            let diff = r.wrapping_sub(trial);
            let keep = core::hint::black_box(0u128.wrapping_sub(diff >> 127));
            r = (r & keep) | (diff & !keep);
            q |= !keep & 1;
        }
        #[cfg(not(feature = "experimental_timing"))]
        if r >= trial {
            r -= trial;
            q |= 1;
        }
    }
    Ok((q + u128::from(r > q)) as i128)
}
