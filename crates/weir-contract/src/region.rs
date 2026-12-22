//! ISO 3166-1 alpha-2 region inference for free-form proxy node names.
//! Anything not confidently recognized stays under `OTHER` instead of a guess.

pub const REGION_ORDER: [&str; 38] = [
    "HK", "TW", "JP", "SG", "KR", "MY", "IN", "TH", "VN", "PH", "ID", "AU", "NZ", "MO", "UK", "DE",
    "FR", "IT", "NL", "TR", "RU", "CH", "SE", "ES", "PL", "IE", "FI", "NO", "UA", "US", "CA", "BR",
    "AR", "MX", "CL", "AE", "IL", "ZA",
];
pub const OTHER_REGION: &str = "OTHER";

const REGION_ALIASES: &[(&str, &[&str])] = &[
    ("HK", &["hk", "hkg"]),
    ("TW", &["tw", "twn"]),
    ("JP", &["jp", "jpn"]),
    ("SG", &["sg", "sgp"]),
    ("KR", &["kr", "kor"]),
    ("MY", &["my", "mys"]),
    ("IN", &["in", "ind"]),
    ("TH", &["th", "tha"]),
    ("VN", &["vn", "vnm"]),
    ("PH", &["ph", "phl"]),
    ("ID", &["id", "idn"]),
    ("AU", &["au", "aus"]),
    ("NZ", &["nz", "nzl"]),
    ("MO", &["mo", "mac"]),
    ("UK", &["uk", "gb", "gbr"]),
    ("DE", &["de", "deu"]),
    ("FR", &["fr", "fra"]),
    ("IT", &["it", "ita"]),
    ("NL", &["nl", "nld"]),
    ("TR", &["tr", "tur"]),
    ("RU", &["ru", "rus"]),
    ("CH", &["ch", "che"]),
    ("SE", &["se", "swe"]),
    ("ES", &["es", "esp"]),
    ("PL", &["pl", "pol"]),
    ("IE", &["ie", "irl"]),
    ("FI", &["fi", "fin"]),
    ("NO", &["no", "nor"]),
    ("UA", &["ua", "ukr"]),
    ("US", &["us", "usa"]),
    ("CA", &["ca", "can"]),
    ("BR", &["br", "bra"]),
    ("AR", &["ar", "arg"]),
    ("MX", &["mx", "mex"]),
    ("CL", &["cl", "chl"]),
    ("AE", &["ae", "are", "uae"]),
    ("IL", &["il", "isr"]),
    ("ZA", &["za", "zaf"]),
];

/// Two-letter codes that are unambiguous enough to match in lowercase names.
/// Ambiguous English words (`in`, `my`, `it`, `no`, `id`, `us`) need uppercase.
const STRONG_LOWER_CODES: &[&str] = &[
    "hk", "tw", "jp", "sg", "kr", "th", "vn", "ph", "au", "nz", "mo", "uk", "gb", "de", "fr", "nl",
    "tr", "ru", "ch", "se", "es", "pl", "ie", "fi", "ua", "ca", "br", "ar", "mx", "cl", "ae", "il",
    "za",
];

const REGION_KEYWORDS: &[(&str, &[&str])] = &[
    (
        "HK",
        &[
            "hong kong",
            "hongkong",
            "\u{9999}\u{6e2f}",
            "\u{6e2f}\u{5c9b}",
            "\u{4e5d}\u{9f99}",
            "\u{65b0}\u{754c}",
            "central",
            "kowloon",
            "tsim sha tsui",
        ],
    ),
    (
        "TW",
        &[
            "taiwan",
            "taipei",
            "taichung",
            "kaohsiung",
            "hsinchu",
            "tainan",
            "\u{53f0}\u{6e7e}",
            "\u{53f0}\u{7063}",
            "\u{53f0}\u{5317}",
            "\u{81fa}\u{5317}",
            "\u{65b0}\u{5317}",
            "\u{6843}\u{56ed}",
            "\u{53f0}\u{4e2d}",
            "\u{53f0}\u{5357}",
            "\u{9ad8}\u{96c4}",
            "\u{82b1}\u{83b2}",
        ],
    ),
    (
        "JP",
        &[
            "japan",
            "tokyo",
            "osaka",
            "nagoya",
            "yokohama",
            "saitama",
            "sapporo",
            "fukuoka",
            "okinawa",
            "\u{65e5}\u{672c}",
            "\u{4e1c}\u{4eac}",
            "\u{6771}\u{4eac}",
            "\u{5927}\u{962a}",
            "\u{540d}\u{53e4}\u{5c4b}",
            "\u{6a2a}\u{6ee8}",
            "\u{57fc}\u{7389}",
            "\u{672d}\u{5e4c}",
            "\u{798f}\u{5188}",
            "\u{51b2}\u{7ef3}",
        ],
    ),
    (
        "SG",
        &["singapore", "\u{65b0}\u{52a0}\u{5761}", "\u{72ee}\u{57ce}"],
    ),
    (
        "KR",
        &[
            "korea",
            "seoul",
            "busan",
            "incheon",
            "\u{97e9}\u{56fd}",
            "\u{97d3}\u{570b}",
            "\u{9996}\u{5c14}",
            "\u{9996}\u{723e}",
            "\u{91dc}\u{5c71}",
            "\u{4ec1}\u{5ddd}",
        ],
    ),
    (
        "MY",
        &[
            "malaysia",
            "kuala lumpur",
            "johor",
            "penang",
            "\u{9a6c}\u{6765}\u{897f}\u{4e9a}",
            "\u{99ac}\u{4f86}\u{897f}\u{4e9e}",
            "\u{5409}\u{9686}\u{5761}",
            "\u{65b0}\u{5c71}",
            "\u{69df}\u{57ce}",
        ],
    ),
    (
        "IN",
        &[
            "india",
            "mumbai",
            "new delhi",
            "delhi",
            "bangalore",
            "bengaluru",
            "chennai",
            "hyderabad",
            "kolkata",
            "\u{5370}\u{5ea6}",
            "\u{5b5f}\u{4e70}",
            "\u{65b0}\u{5fb7}\u{91cc}",
            "\u{5fb7}\u{91cc}",
            "\u{73ed}\u{52a0}\u{7f57}\u{5c14}",
            "\u{91d1}\u{5948}",
        ],
    ),
    (
        "TH",
        &[
            "thailand",
            "bangkok",
            "chiang mai",
            "phuket",
            "\u{6cf0}\u{56fd}",
            "\u{6cf0}\u{570b}",
            "\u{66fc}\u{8c37}",
            "\u{6e05}\u{8fc8}",
            "\u{666e}\u{5409}",
        ],
    ),
    (
        "VN",
        &[
            "vietnam",
            "viet nam",
            "ho chi minh",
            "hanoi",
            "da nang",
            "\u{8d8a}\u{5357}",
            "\u{80e1}\u{5fd7}\u{660e}",
            "\u{6cb3}\u{5185}",
            "\u{5c98}\u{6e2f}",
        ],
    ),
    (
        "PH",
        &[
            "philippines",
            "manila",
            "cebu",
            "davao",
            "\u{83f2}\u{5f8b}\u{5bbe}",
            "\u{83f2}\u{5f8b}\u{8cd3}",
            "\u{9a6c}\u{5c3c}\u{62c9}",
            "\u{5bbf}\u{52a1}",
        ],
    ),
    (
        "ID",
        &[
            "indonesia",
            "jakarta",
            "surabaya",
            "bali",
            "\u{5370}\u{5c3c}",
            "\u{5370}\u{5ea6}\u{5c3c}\u{897f}\u{4e9a}",
            "\u{5370}\u{5ea6}\u{5c3c}\u{897f}\u{4e9e}",
            "\u{96c5}\u{52a0}\u{8fbe}",
            "\u{6cd7}\u{6c34}",
            "\u{5df4}\u{5398}",
        ],
    ),
    (
        "AU",
        &[
            "australia",
            "sydney",
            "melbourne",
            "brisbane",
            "perth",
            "adelaide",
            "\u{6fb3}\u{5927}\u{5229}\u{4e9a}",
            "\u{6fb3}\u{6d32}",
            "\u{6089}\u{5c3c}",
            "\u{58a8}\u{5c14}\u{672c}",
            "\u{5e03}\u{91cc}\u{65af}\u{73ed}",
            "\u{73c0}\u{65af}",
        ],
    ),
    (
        "NZ",
        &[
            "new zealand",
            "auckland",
            "wellington",
            "christchurch",
            "\u{65b0}\u{897f}\u{5170}",
            "\u{7d10}\u{897f}\u{862d}",
            "\u{5965}\u{514b}\u{5170}",
            "\u{60e0}\u{7075}\u{987f}",
        ],
    ),
    (
        "MO",
        &[
            "macau",
            "macao",
            "\u{6fb3}\u{95e8}",
            "\u{6fb3}\u{9580}",
            "\u{6c39}\u{4ed4}",
        ],
    ),
    (
        "UK",
        &[
            "united kingdom",
            "great britain",
            "britain",
            "england",
            "scotland",
            "wales",
            "london",
            "manchester",
            "birmingham",
            "edinburgh",
            "glasgow",
            "leeds",
            "\u{82f1}\u{56fd}",
            "\u{82f1}\u{570b}",
            "\u{4f26}\u{6566}",
            "\u{66fc}\u{5f7b}\u{65af}\u{7279}",
            "\u{4f2f}\u{660e}\u{7ff0}",
            "\u{7231}\u{4e01}\u{5821}",
        ],
    ),
    (
        "DE",
        &[
            "germany",
            "frankfurt",
            "berlin",
            "munich",
            "munchen",
            "hamburg",
            "\u{5fb7}\u{56fd}",
            "\u{5fb7}\u{570b}",
            "\u{6cd5}\u{5170}\u{514b}\u{798f}",
            "\u{67cf}\u{6797}",
            "\u{6155}\u{5c3c}\u{9ed1}",
            "\u{6c49}\u{5821}",
        ],
    ),
    (
        "FR",
        &[
            "france",
            "paris",
            "marseille",
            "lyon",
            "toulouse",
            "\u{6cd5}\u{56fd}",
            "\u{6cd5}\u{570b}",
            "\u{5df4}\u{9ece}",
            "\u{9a6c}\u{8d5b}",
            "\u{91cc}\u{6602}",
        ],
    ),
    (
        "IT",
        &[
            "italy",
            "milano",
            "rome",
            "roma",
            "turin",
            "venice",
            "\u{610f}\u{5927}\u{5229}",
            "\u{7fa9}\u{5927}\u{5229}",
            "\u{7c73}\u{5170}",
            "\u{7f57}\u{9a6c}",
            "\u{90fd}\u{7075}",
            "\u{5a01}\u{5c3c}\u{65af}",
        ],
    ),
    (
        "NL",
        &[
            "netherlands",
            "holland",
            "amsterdam",
            "rotterdam",
            "the hague",
            "\u{8377}\u{5170}",
            "\u{8377}\u{862d}",
            "\u{963f}\u{59c6}\u{65af}\u{7279}\u{4e39}",
            "\u{9e7f}\u{7279}\u{4e39}",
        ],
    ),
    (
        "TR",
        &[
            "turkey",
            "turkiye",
            "türkiye",
            "istanbul",
            "ankara",
            "izmir",
            "\u{571f}\u{8033}\u{5176}",
            "\u{4f0a}\u{65af}\u{5766}\u{5e03}\u{5c14}",
            "\u{5b89}\u{5361}\u{62c9}",
        ],
    ),
    (
        "RU",
        &[
            "russia",
            "moscow",
            "saint petersburg",
            "st petersburg",
            "vladivostok",
            "novosibirsk",
            "\u{4fc4}\u{7f57}\u{65af}",
            "\u{4fc4}\u{7f85}\u{65af}",
            "\u{83ab}\u{65af}\u{79d1}",
            "\u{5723}\u{5f7c}\u{5f97}\u{5821}",
            "\u{7b26}\u{62c9}\u{8fea}\u{6c83}\u{65af}\u{6258}\u{514b}",
        ],
    ),
    (
        "CH",
        &[
            "switzerland",
            "zurich",
            "zürich",
            "geneva",
            "basel",
            "\u{745e}\u{58eb}",
            "\u{82cf}\u{9ece}\u{4e16}",
            "\u{65e5}\u{5185}\u{74e6}",
        ],
    ),
    (
        "SE",
        &[
            "sweden",
            "stockholm",
            "gothenburg",
            "malmo",
            "\u{745e}\u{5178}",
            "\u{65af}\u{5fb7}\u{54e5}\u{5c14}\u{6469}",
            "\u{54e5}\u{5fb7}\u{5821}",
        ],
    ),
    (
        "ES",
        &[
            "spain",
            "madrid",
            "barcelona",
            "valencia",
            "seville",
            "\u{897f}\u{73ed}\u{7259}",
            "\u{9a6c}\u{5fb7}\u{91cc}",
            "\u{5df4}\u{585e}\u{7f57}\u{90a3}",
            "\u{74e6}\u{4f26}\u{897f}\u{4e9a}",
        ],
    ),
    (
        "PL",
        &[
            "poland",
            "warsaw",
            "krakow",
            "wroclaw",
            "\u{6ce2}\u{5170}",
            "\u{6ce2}\u{862d}",
            "\u{534e}\u{6c99}",
            "\u{514b}\u{62c9}\u{79d1}\u{592b}",
        ],
    ),
    (
        "IE",
        &[
            "ireland",
            "dublin",
            "cork",
            "galway",
            "\u{7231}\u{5c14}\u{5170}",
            "\u{611b}\u{723e}\u{862d}",
            "\u{90fd}\u{67cf}\u{6797}",
        ],
    ),
    (
        "FI",
        &[
            "finland",
            "helsinki",
            "espoo",
            "tampere",
            "\u{82ac}\u{5170}",
            "\u{82ac}\u{862d}",
            "\u{8d6b}\u{5c14}\u{8f9b}\u{57fa}",
        ],
    ),
    (
        "NO",
        &[
            "norway",
            "oslo",
            "bergen",
            "trondheim",
            "\u{632a}\u{5a01}",
            "\u{5965}\u{65af}\u{9646}",
        ],
    ),
    (
        "UA",
        &[
            "ukraine",
            "kyiv",
            "kiev",
            "kharkiv",
            "odesa",
            "odessa",
            "\u{4e4c}\u{514b}\u{5170}",
            "\u{70cf}\u{514b}\u{862d}",
            "\u{57fa}\u{8f85}",
            "\u{54c8}\u{5c14}\u{79d1}\u{592b}",
            "\u{6556}\u{5fb7}\u{8428}",
        ],
    ),
    (
        "US",
        &[
            "united states",
            "america",
            "los angeles",
            "san francisco",
            "silicon valley",
            "san jose",
            "new york",
            "seattle",
            "chicago",
            "dallas",
            "miami",
            "washington",
            "boston",
            "phoenix",
            "denver",
            "las vegas",
            "houston",
            "atlanta",
            "portland",
            "ashburn",
            "virginia",
            "\u{7f8e}\u{56fd}",
            "\u{7f8e}\u{570b}",
            "\u{6d1b}\u{6749}\u{77f6}",
            "\u{65e7}\u{91d1}\u{5c71}",
            "\u{7845}\u{8c37}",
            "\u{7ebd}\u{7ea6}",
            "\u{897f}\u{96c5}\u{56fe}",
            "\u{829d}\u{52a0}\u{54e5}",
            "\u{8fbe}\u{62c9}\u{65af}",
            "\u{8fc8}\u{963f}\u{5bc6}",
            "\u{534e}\u{76db}\u{987f}",
            "\u{6ce2}\u{58eb}\u{987f}",
            "\u{51e4}\u{51f0}\u{57ce}",
            "\u{4e39}\u{4f5b}",
            "\u{62c9}\u{65af}\u{7ef4}\u{52a0}\u{65af}",
            "\u{5723}\u{4f55}\u{585e}",
            "\u{4f11}\u{65af}\u{987f}",
            "\u{4e9a}\u{7279}\u{5170}\u{5927}",
            "\u{6ce2}\u{7279}\u{5170}",
        ],
    ),
    (
        "CA",
        &[
            "canada",
            "toronto",
            "vancouver",
            "montreal",
            "calgary",
            "ottawa",
            "\u{52a0}\u{62ff}\u{5927}",
            "\u{591a}\u{4f26}\u{591a}",
            "\u{6e29}\u{54e5}\u{534e}",
            "\u{8499}\u{7279}\u{5229}\u{5c14}",
            "\u{5361}\u{5c14}\u{52a0}\u{91cc}",
            "\u{6e25}\u{592a}\u{534e}",
        ],
    ),
    (
        "BR",
        &[
            "brazil",
            "brasil",
            "sao paulo",
            "são paulo",
            "rio de janeiro",
            "\u{5df4}\u{897f}",
            "\u{5723}\u{4fdd}\u{7f57}",
            "\u{91cc}\u{7ea6}",
            "\u{91cc}\u{7ea6}\u{70ed}\u{5185}\u{5362}",
        ],
    ),
    (
        "AR",
        &[
            "argentina",
            "buenos aires",
            "cordoba",
            "\u{963f}\u{6839}\u{5ef7}",
            "\u{5e03}\u{5b9c}\u{8bfa}\u{65af}\u{827e}\u{5229}\u{65af}",
        ],
    ),
    (
        "MX",
        &[
            "mexico",
            "ciudad de mexico",
            "cdmx",
            "guadalajara",
            "monterrey",
            "\u{58a8}\u{897f}\u{54e5}",
            "\u{58a8}\u{897f}\u{54e5}\u{57ce}",
        ],
    ),
    (
        "CL",
        &[
            "chile",
            "santiago",
            "valparaiso",
            "\u{667a}\u{5229}",
            "\u{5723}\u{5730}\u{4e9a}\u{54e5}",
            "\u{74e6}\u{5c14}\u{5e15}\u{83b1}\u{7d22}",
        ],
    ),
    (
        "AE",
        &[
            "united arab emirates",
            "dubai",
            "abu dhabi",
            "\u{963f}\u{8054}\u{914b}",
            "\u{963f}\u{806f}\u{914b}",
            "\u{8fea}\u{62dc}",
            "\u{675c}\u{62dc}",
            "\u{963f}\u{5e03}\u{624e}\u{6bd4}",
        ],
    ),
    (
        "IL",
        &[
            "israel",
            "tel aviv",
            "jerusalem",
            "haifa",
            "\u{4ee5}\u{8272}\u{5217}",
            "\u{7279}\u{62c9}\u{7ef4}\u{592b}",
            "\u{8036}\u{8def}\u{6492}\u{51b7}",
        ],
    ),
    (
        "ZA",
        &[
            "south africa",
            "johannesburg",
            "cape town",
            "durban",
            "\u{5357}\u{975e}",
            "\u{7ea6}\u{7ff0}\u{5185}\u{65af}\u{5821}",
            "\u{5f00}\u{666e}\u{6566}",
        ],
    ),
];

fn regional_indicator(ch: char) -> Option<char> {
    let code = ch as u32;
    if (0x1F1E6..=0x1F1FF).contains(&code) {
        char::from_u32('A' as u32 + (code - 0x1F1E6))
    } else {
        None
    }
}

fn region_for_code(code: &str) -> Option<&'static str> {
    let upper = code.trim().to_ascii_uppercase();
    let canonical = if upper == "GB" { "UK" } else { upper.as_str() };
    REGION_ORDER
        .iter()
        .copied()
        .find(|region| *region == canonical)
}

fn infer_flag_region(name: &str) -> Option<&'static str> {
    let chars: Vec<char> = name.chars().collect();
    let mut ix = 0usize;
    while ix + 1 < chars.len() {
        if let (Some(first), Some(second)) = (
            regional_indicator(chars[ix]),
            regional_indicator(chars[ix + 1]),
        ) {
            let code: String = [first, second].into_iter().collect();
            if let Some(region) = region_for_code(&code) {
                return Some(region);
            }
            ix += 2;
            continue;
        }
        ix += 1;
    }
    None
}

fn infer_code_tokens(name: &str) -> Option<&'static str> {
    let mut tokens: Vec<(String, bool)> = Vec::new();
    let mut current = String::new();
    let mut upper_letters = true;
    let mut has_letter = false;
    let flush = |tokens: &mut Vec<(String, bool)>,
                 current: &mut String,
                 upper_letters: &mut bool,
                 has_letter: &mut bool| {
        if current.is_empty() {
            return;
        }
        if *has_letter {
            tokens.push((current.to_ascii_lowercase(), *upper_letters));
        }
        current.clear();
        *upper_letters = true;
        *has_letter = false;
    };
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            current.push(ch);
            if ch.is_ascii_alphabetic() {
                has_letter = true;
                if !ch.is_ascii_uppercase() {
                    upper_letters = false;
                }
            }
        } else {
            flush(
                &mut tokens,
                &mut current,
                &mut upper_letters,
                &mut has_letter,
            );
        }
    }
    flush(
        &mut tokens,
        &mut current,
        &mut upper_letters,
        &mut has_letter,
    );

    for (code, aliases) in REGION_ALIASES {
        for (token, was_upper) in &tokens {
            let letters = token.trim_end_matches(|ch: char| ch.is_ascii_digit());
            if letters.is_empty() || letters.len() > 3 || !aliases.contains(&letters) {
                continue;
            }
            let strong = letters.len() == 2 && STRONG_LOWER_CODES.contains(&letters);
            if *was_upper || strong {
                return Some(code);
            }
        }
    }
    None
}

fn is_ascii_word(ch: char) -> bool {
    ch.is_alphanumeric()
}

fn normalized_ascii(name: &str) -> String {
    let lower = name.to_lowercase();
    let mut out = String::with_capacity(lower.len() + 2);
    out.push(' ');
    let mut last_space = true;
    for ch in lower.chars() {
        if is_ascii_word(ch) {
            out.push(ch);
            last_space = false;
        } else if !last_space {
            out.push(' ');
            last_space = true;
        }
    }
    if !last_space {
        out.push(' ');
    }
    out
}

fn infer_keyword_region(name: &str) -> Option<&'static str> {
    let lower = name.to_lowercase();
    let normalized = normalized_ascii(name);
    let mut best: Option<(usize, usize, &'static str)> = None;
    for (rank, (code, keywords)) in REGION_KEYWORDS.iter().enumerate() {
        for keyword in *keywords {
            let matched = if keyword.is_ascii() {
                normalized.contains(&format!(" {keyword} "))
            } else {
                lower.contains(*keyword)
            };
            if !matched {
                continue;
            }
            let length = keyword.chars().count();
            let better = match best {
                None => true,
                Some((best_len, best_rank, _)) => {
                    length > best_len || (length == best_len && rank < best_rank)
                }
            };
            if better {
                best = Some((length, rank, code));
            }
        }
    }
    best.map(|(_, _, code)| code)
}

/// Maps free-form node names to a stable region code. Anything not confidently
/// recognized is grouped under `OTHER` instead of being guessed.
pub fn infer_region(name: &str) -> &'static str {
    if let Some(region) = infer_flag_region(name) {
        return region;
    }
    if let Some(region) = infer_code_tokens(name) {
        return region;
    }
    infer_keyword_region(name).unwrap_or(OTHER_REGION)
}

pub fn normalize_region(raw: &str) -> &'static str {
    let upper = raw.trim().to_ascii_uppercase();
    region_for_code(&upper).unwrap_or(OTHER_REGION)
}

#[cfg(test)]
mod tests {
    use super::{OTHER_REGION, REGION_ORDER, infer_region, normalize_region};

    #[test]
    fn region_order_covers_iso_codes_without_duplicates() {
        assert_eq!(REGION_ORDER.len(), 38);
        let unique: std::collections::BTreeSet<&str> = REGION_ORDER.into_iter().collect();
        assert_eq!(unique.len(), REGION_ORDER.len());
        for code in [
            "HK", "TW", "JP", "SG", "KR", "MY", "IN", "TH", "VN", "PH", "ID", "AU",
        ] {
            assert!(REGION_ORDER.contains(&code), "missing {code}");
        }
        for code in [
            "NZ", "MO", "UK", "DE", "FR", "IT", "NL", "TR", "RU", "CH", "SE", "ES",
        ] {
            assert!(REGION_ORDER.contains(&code), "missing {code}");
        }
        for code in [
            "PL", "IE", "FI", "NO", "UA", "US", "CA", "BR", "AR", "MX", "CL", "AE",
        ] {
            assert!(REGION_ORDER.contains(&code), "missing {code}");
        }
        assert!(REGION_ORDER.contains(&"IL") && REGION_ORDER.contains(&"ZA"));
    }

    #[test]
    fn infers_chinese_and_english_names_for_new_regions() {
        assert_eq!(infer_region("马来西亚·AWS"), "MY");
        assert_eq!(infer_region("马来西亚 吉隆坡 01"), "MY");
        assert_eq!(infer_region("印度·电信"), "IN");
        assert_eq!(infer_region("印度尼西亚 雅加达"), "ID");
        assert_eq!(infer_region("土耳其·直连"), "TR");
        assert_eq!(infer_region("意大利·直连"), "IT");
        assert_eq!(infer_region("法国·直连"), "FR");
        assert_eq!(infer_region("德国 Frankfurt 01"), "DE");
        assert_eq!(infer_region("英国 London 01"), "UK");
        assert_eq!(infer_region("荷兰 Amsterdam"), "NL");
        assert_eq!(infer_region("瑞士 Zurich"), "CH");
        assert_eq!(infer_region("瑞典 Stockholm"), "SE");
        assert_eq!(infer_region("西班牙 Madrid"), "ES");
        assert_eq!(infer_region("波兰 Warsaw"), "PL");
        assert_eq!(infer_region("爱尔兰 Dublin"), "IE");
        assert_eq!(infer_region("芬兰 Helsinki"), "FI");
        assert_eq!(infer_region("挪威 Oslo"), "NO");
        assert_eq!(infer_region("乌克兰 Kyiv"), "UA");
        assert_eq!(infer_region("俄罗斯 Moscow"), "RU");
        assert_eq!(infer_region("泰国 Bangkok"), "TH");
        assert_eq!(infer_region("越南 Ho Chi Minh"), "VN");
        assert_eq!(infer_region("菲律宾 Manila"), "PH");
        assert_eq!(infer_region("澳大利亚 Sydney"), "AU");
        assert_eq!(infer_region("新西兰 Auckland"), "NZ");
        assert_eq!(infer_region("澳门 CTM"), "MO");
        assert_eq!(infer_region("加拿大 Toronto"), "CA");
        assert_eq!(infer_region("巴西 São Paulo"), "BR");
        assert_eq!(infer_region("阿根廷 Buenos Aires"), "AR");
        assert_eq!(infer_region("墨西哥 CDMX"), "MX");
        assert_eq!(infer_region("智利 Santiago"), "CL");
        assert_eq!(infer_region("阿联酋 迪拜"), "AE");
        assert_eq!(infer_region("阿布扎比 UAE"), "AE");
        assert_eq!(infer_region("以色列 Tel Aviv"), "IL");
        assert_eq!(infer_region("南非 Johannesburg"), "ZA");
    }

    #[test]
    fn infers_codes_flags_and_legacy_regions() {
        assert_eq!(infer_region("Tokyo-15"), "JP");
        assert_eq!(infer_region("Osaka-65"), "JP");
        assert_eq!(infer_region("London-180"), "UK");
        assert_eq!(infer_region("Australia Plus"), "AU");
        assert_eq!(infer_region("JP01"), "JP");
        assert_eq!(infer_region("US-02"), "US");
        assert_eq!(infer_region("US 03"), "US");
        assert_eq!(infer_region("MY-AWS-01"), "MY");
        assert_eq!(infer_region("TR-01"), "TR");
        assert_eq!(infer_region("GB-London"), "UK");
        assert_eq!(infer_region("🇭🇰 Hong Kong 01"), "HK");
        assert_eq!(infer_region("🇯🇵 Tokyo"), "JP");
        assert_eq!(infer_region("🇲🇾 Kuala Lumpur"), "MY");
        assert_eq!(infer_region("🇬🇧 London"), "UK");
        assert_eq!(infer_region("🇦🇪 Dubai"), "AE");
        assert_eq!(infer_region("🇿🇦 Cape Town"), "ZA");
        assert_eq!(infer_region("unknown node"), OTHER_REGION);
        assert_eq!(infer_region("mystery node"), OTHER_REGION);
        assert_eq!(infer_region("my favourite node"), OTHER_REGION);
        assert_eq!(infer_region("it works in no time"), OTHER_REGION);
        assert_eq!(infer_region("Romania backup"), OTHER_REGION);
        assert_eq!(normalize_region("jp"), "JP");
        assert_eq!(normalize_region("gb"), "UK");
        assert_eq!(normalize_region("GB"), "UK");
        assert_eq!(normalize_region("LO"), OTHER_REGION);
    }

    #[test]
    fn long_keywords_win_over_short_substrings() {
        assert_eq!(infer_region("印度尼西亚 01"), "ID");
        assert_eq!(infer_region("印度 01"), "IN");
        assert_eq!(infer_region("South Africa 01"), "ZA");
        assert_eq!(infer_region("United Arab Emirates 01"), "AE");
        assert_eq!(infer_region("United States 01"), "US");
        assert_eq!(infer_region("New Zealand 01"), "NZ");
    }
}
