//! Base85 for the `[[[a:b:c]]]` wire format: the alphabet of RFC 1924, applied group by group like Python's
//! `base64.b85encode` does. Four bytes become five digits, a short last group of n bytes becomes n + 1 digits.
//! None of the digits is a bracket or a colon, so the framing of the wire format stays unambiguous.

const ALPHABET: &[u8; 85] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

pub(crate) fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(4) * 5);
    for group in data.chunks(4) {
        let mut bytes = [0u8; 4];
        bytes[..group.len()].copy_from_slice(group);
        let mut value = u32::from_be_bytes(bytes);
        let mut digits = [0u8; 5];
        for digit in digits.iter_mut().rev() {
            *digit = ALPHABET[(value % 85) as usize];
            value /= 85;
        }
        // the zeros that filled up a short group are not worth a digit
        out.extend(digits[..group.len() + 1].iter().map(|&digit| char::from(digit)));
    }
    out
}

/**
 * The strict inverse of `encode`: everything `encode` can not have produced is an error, so there is exactly one
 * spelling per byte string. Summing up the digits of a group in a u32, as the base85 crate does, panics or wraps
 * around into other bytes for garbage above u32::MAX.
 */
pub(crate) fn decode(s: &str) -> Result<Vec<u8>, &'static str> {
    const ERROR: &str = "Base85 decoding failed";
    let mut out = Vec::with_capacity(s.len() / 5 * 4 + 3);
    for group in s.as_bytes().chunks(5) {
        // a single leftover digit is too little for even one byte
        if group.len() == 1 {
            return Err(ERROR);
        }
        let mut value: u64 = 0;
        for i in 0..5 {
            // the missing digits of the last group are the highest ones, the surplus bytes get cut off below
            let digit = match group.get(i) {
                Some(c) => ALPHABET.iter().position(|a| a == c).ok_or(ERROR)? as u64,
                None => 84,
            };
            value = value * 85 + digit;
        }
        let value = u32::try_from(value).map_err(|_| ERROR)?;
        out.extend_from_slice(&value.to_be_bytes()[..group.len() - 1]);
    }
    // the digits of a short last group are not fully pinned down by the bytes, so insist on the one spelling encode uses
    if encode(&out) != s {
        return Err(ERROR);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Python's base64.b85encode makes of them, `|NsC0` is u32::MAX and with that the biggest group there is
    const KNOWN_ANSWERS: &[(&[u8], &str)] = &[
        (b"", ""),
        (b"a", "VE"),
        (b"ab", "VPX"),
        (b"abc", "VPaz"),
        (b"abcd", "VPa!s"),
        (b"abcde", "VPa!sWd"),
        (b"hello world", "Xk~0{Zy<MXa%^M"),
        (b"\x00", "00"),
        (b"\xff", "{{"),
        (b"\x00\x00\x00\x00", "00000"),
        (b"\x00\x00\x00\x01", "00001"),
        (b"\xff\xff\xff\xff", "|NsC0"),
        (b"\x00\x00\x00\x00\x00", "0000000"),
        (b"\xff\xff\xff\xff\xff", "|NsC0{{"),
    ];

    /// Writes a number as the five digits of a group
    fn group(mut value: u64) -> String {
        let mut digits = [0u8; 5];
        for digit in digits.iter_mut().rev() {
            *digit = ALPHABET[(value % 85) as usize];
            value /= 85;
        }
        digits.iter().map(|&digit| char::from(digit)).collect()
    }

    #[test]
    fn test_alphabet_has_85_distinct_digits_and_none_of_the_framing() {
        let mut sorted = ALPHABET.to_vec();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 85);
        assert!(ALPHABET.iter().all(|c| c.is_ascii_graphic() && !b"[]:".contains(c)));
    }

    #[test]
    fn test_known_answers() {
        for (data, text) in KNOWN_ANSWERS {
            assert_eq!(encode(data), *text);
            assert_eq!(decode(text), Ok(data.to_vec()));
        }
    }

    #[test]
    fn test_encode_output_has_the_expected_shape() {
        for len in 0..=64usize {
            let data: Vec<u8> = (0..len).map(|_| rand::random::<u8>()).collect();
            let text = encode(&data);
            assert_eq!(text.len(), len / 4 * 5 + if len % 4 == 0 { 0 } else { len % 4 + 1 });
            assert!(text.bytes().all(|c| ALPHABET.contains(&c)));
        }
    }

    #[test]
    fn test_decode_inverts_encode() {
        for len in 0..=64usize {
            let random: Vec<u8> = (0..len).map(|_| rand::random::<u8>()).collect();
            for data in [vec![0u8; len], vec![0xFFu8; len], random] {
                assert_eq!(decode(&encode(&data)), Ok(data));
            }
        }
    }

    #[test]
    fn test_decode_inverts_encode_for_all_one_and_two_bytes() {
        for a in 0..=255u8 {
            assert_eq!(decode(&encode(&[a])), Ok(vec![a]));
            for b in 0..=255u8 {
                assert_eq!(decode(&encode(&[a, b])), Ok(vec![a, b]));
            }
        }
    }

    #[test]
    fn test_decode_accepts_exactly_one_spelling_of_short_inputs() {
        // every one and two byte value has one spelling of two and three digits, none of the others may get through
        for (digits, byte_strings) in [(2u32, 1usize << 8), (3, 1 << 16)] {
            let mut accepted = 0;
            for n in 0..85usize.pow(digits) {
                let mut text = [0u8; 3];
                let mut rest = n;
                for slot in text[..digits as usize].iter_mut().rev() {
                    *slot = ALPHABET[rest % 85];
                    rest /= 85;
                }
                let text = std::str::from_utf8(&text[..digits as usize]).unwrap();
                if let Ok(data) = decode(text) {
                    assert_eq!(encode(&data), text);
                    accepted += 1;
                }
            }
            assert_eq!(accepted, byte_strings, "{} digits", digits);
        }
    }

    #[test]
    fn test_group_is_limited_to_what_four_bytes_hold() {
        assert_eq!(decode(&group(u32::MAX.into())), Ok(vec![0xFF; 4]));
        // this is where the u32 arithmetic of the base85 crate overflowed
        assert!(decode(&group(u64::from(u32::MAX) + 1)).is_err());
        assert!(decode(&group(85u64.pow(5) - 1)).is_err());
        assert!(decode("~~~~~").is_err());
        assert!(decode("|||||").is_err());
    }

    #[test]
    fn test_decode_refuses_what_encode_never_produces() {
        // "VE" is "a" and "VF" would be a second spelling of it
        assert_eq!(decode("VE"), Ok(b"a".to_vec()));
        assert!(decode("VF").is_err());
        // a single digit left over, characters outside of the alphabet
        assert!(decode("V").is_err());
        assert!(decode("VPRomV").is_err());
        assert!(decode("VE ").is_err());
        assert!(decode("VE\n").is_err());
        assert!(decode("V\u{c9}").is_err());
        for c in (0u8..128).filter(|c| !ALPHABET.contains(c)) {
            assert!(decode(&format!("V{}", char::from(c))).is_err(), "{:?}", char::from(c));
        }
    }

    #[test]
    fn test_decode_survives_garbage_and_only_takes_what_encode_makes() {
        let pool: Vec<char> = ALPHABET.iter().map(|&c| char::from(c))
            .chain([' ', ':', '[', ']', '\n', '\0', '\u{e9}', '\u{20ac}', '\u{1f600}'])
            .collect();
        let (mut accepted, mut refused) = (0, 0);
        for _ in 0..20_000 {
            let text: String = (0..rand::random_range(0..25)).map(|_| pool[rand::random_range(0..pool.len())]).collect();
            match decode(&text) {
                Ok(data) => {
                    assert_eq!(encode(&data), text);
                    accepted += 1;
                }
                Err(_) => refused += 1,
            }
        }
        // otherwise this test would silently check one side only
        assert!(accepted > 100 && refused > 100, "{} accepted, {} refused", accepted, refused);
    }
}
