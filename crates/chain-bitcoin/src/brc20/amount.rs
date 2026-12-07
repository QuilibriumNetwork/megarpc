//! BRC-20's numbers, as OPI reads and prints them (ported from opi-brc20's `indexer/utils.rs`
//! and `types/events/event.rs`, OPI v4.2.0, Apache-2.0).
//!
//! An amount is a positive decimal string with at most the ticker's decimals after its point,
//! held as an integer of 18 decimals; it is at most (2^64 - 1) * 10^18.

/// The most decimals a ticker has.
pub const MAX_DECIMALS: u8 = 18;
/// The largest amount, in units of 10^-18.
pub const MAX_AMOUNT: u128 = (u64::MAX as u128) * 10u128.pow(18);

/// Digits with at most one point, neither first nor last, and at most 18 digits after it.
fn is_positive_decimal(number: &str) -> bool {
    if number.is_empty() {
        return false;
    }
    let mut has_dot = false;
    let mut digits_after_dot = 0;
    // OPI compares a character's position with the length in bytes; any character past ASCII
    // fails the digit test anyway, so the two agree.
    for (i, c) in number.chars().enumerate() {
        if c == '.' {
            if i == 0 || i == number.len() - 1 || has_dot {
                return false;
            }
            has_dot = true;
        } else if !c.is_ascii_digit() {
            return false;
        } else if has_dot {
            digits_after_dot += 1;
        }
    }
    digits_after_dot <= MAX_DECIMALS as usize
}

/// An amount field: `number` with at most `decimals` decimals, as an integer of 18 decimals
/// (OPI's `get_amount_value`, with no default). `None` when it is missing or invalid, too
/// large, or zero where zero isn't allowed.
pub fn amount(number: Option<&str>, decimals: u8, allow_zero: bool) -> Option<u128> {
    let number = number?;
    if !is_positive_decimal(number) {
        return None;
    }
    let mut digits = String::with_capacity(number.len() + 18);
    match number.find('.') {
        Some(dot) => {
            let (integer, fraction) = (&number[..dot], &number[dot + 1..]);
            if fraction.len() > decimals as usize {
                return None;
            }
            digits.push_str(integer);
            digits.push_str(fraction);
            digits.extend(std::iter::repeat_n('0', 18 - fraction.len()));
        }
        None => {
            digits.push_str(number);
            digits.extend(std::iter::repeat_n('0', 18));
        }
    }
    let value = digits.parse::<u128>().ok()?;
    if value > MAX_AMOUNT || (value == 0 && !allow_zero) {
        return None;
    }
    Some(value)
}

/// A deploy's `dec`: digits, at most 18; 18 when it is missing (OPI's `get_decimals_value`).
pub fn decimals(number: Option<&str>) -> Option<u8> {
    let Some(number) = number else { return Some(MAX_DECIMALS) };
    if number.is_empty() || !number.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    number.parse::<u8>().ok().filter(|d| *d <= MAX_DECIMALS)
}

/// An amount of 18 decimals printed with `decimals` of them (OPI's
/// `number_string_with_full_decimals`): digits are cut, not rounded.
pub fn display(number: u128, decimals: u8) -> String {
    let mut s = number.to_string();
    if s.len() <= 18 {
        s = format!("0{s:0>18}");
    }
    s.truncate(s.len() - 18 + decimals as usize);
    if decimals > 0 {
        s.insert(s.len() - decimals as usize, '.');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const E18: u128 = 1_000_000_000_000_000_000;

    #[test]
    fn amounts_as_opi_reads_them() {
        assert_eq!(amount(Some("1"), 18, false), Some(E18));
        assert_eq!(amount(Some("1.5"), 1, false), Some(E18 + E18 / 2));
        assert_eq!(amount(Some("0001.50"), 2, false), Some(E18 + E18 / 2));
        assert_eq!(amount(Some("1.55"), 1, false), None, "more decimals than the ticker's");
        assert_eq!(amount(Some("0"), 18, false), None);
        assert_eq!(amount(Some("0"), 18, true), Some(0));
        assert_eq!(amount(Some("0.0"), 18, true), Some(0));
        for bad in ["", ".5", "5.", "1.2.3", "-1", "+1", "1e3", " 1", "１", "1.é"] {
            assert_eq!(amount(Some(bad), 18, true), None, "{bad:?}");
        }
        assert_eq!(amount(Some(&format!("0.{}", "1".repeat(19))), 18, true), None, "19 decimals");
        assert_eq!(amount(None, 18, true), None);
        assert_eq!(amount(Some("18446744073709551615"), 18, false), Some(MAX_AMOUNT));
        assert_eq!(amount(Some("18446744073709551616"), 18, false), None);
        assert_eq!(amount(Some(&"9".repeat(40)), 0, false), None, "past u128");
    }

    #[test]
    fn decimals_as_opi_reads_them() {
        assert_eq!(decimals(None), Some(18));
        assert_eq!(decimals(Some("0")), Some(0));
        assert_eq!(decimals(Some("18")), Some(18));
        assert_eq!(decimals(Some("018")), Some(18));
        assert_eq!(decimals(Some("19")), None);
        assert_eq!(decimals(Some("256")), None);
        assert_eq!(decimals(Some("")), None);
        assert_eq!(decimals(Some("1.0")), None);
    }

    /// OPI's own cases (`test_number_string_with_full_decimals`).
    #[test]
    fn amounts_print_as_opi_prints_them() {
        assert_eq!(display(200000000000000000, 18), "0.200000000000000000");
        assert_eq!(display(21000000000000000000000000, 8), "21000000.00000000");
        assert_eq!(display(1234567890000000000000000, 2), "1234567.89");
        assert_eq!(display(12300000000000000000, 5), "12.30000");
        assert_eq!(display(12345678000000000000000000, 0), "12345678");
        assert_eq!(display(0, 3), "0.000");
        assert_eq!(display(0, 0), "0");
    }
}
