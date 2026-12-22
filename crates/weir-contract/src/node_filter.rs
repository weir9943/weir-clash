//! Detection of airport/subscription metadata rows that look like proxy
//! nodes but only carry notices, traffic counters, expiry dates or links.
//! The matcher stays conservative so ordinary region and line names are never
//! hidden or moved.

const INFORMATIONAL_CJK: &[&str] = &[
    "\u{5b98}\u{7f51}",
    "\u{7f51}\u{5740}",
    "\u{57df}\u{540d}",
    "\u{5269}\u{4f59}\u{6d41}\u{91cf}",
    "\u{6c38}\u{4e45}\u{6d41}\u{91cf}",
    "\u{603b}\u{6d41}\u{91cf}",
    "\u{5df2}\u{7528}\u{6d41}\u{91cf}",
    "\u{6d41}\u{91cf}\u{91cd}\u{7f6e}",
    "\u{6d41}\u{91cf}:",
    "\u{6d41}\u{91cf}：",
    "\u{8ddd}\u{79bb}\u{4e0b}\u{6b21}\u{91cd}\u{7f6e}",
    "\u{5957}\u{9910}",
    "\u{5230}\u{671f}",
    "\u{8fc7}\u{671f}",
    "\u{91cd}\u{7f6e}",
    "\u{7eed}\u{8d39}",
    "\u{5931}\u{8054}",
    "\u{901a}\u{77e5}",
    "\u{516c}\u{544a}",
    "\u{5ba2}\u{670d}",
    "\u{7535}\u{62a5}",
    "tg\u{7fa4}",
    "tg \u{7fa4}",
    "\u{9891}\u{9053}",
    "\u{8ba2}\u{9605}\u{5730}\u{5740}",
    "\u{6700}\u{65b0}\u{5730}\u{5740}",
    "\u{53d1}\u{5e03}\u{9875}",
    "\u{8282}\u{70b9}\u{8d2d}\u{4e70}",
];

const INFORMATIONAL_EN: &[&str] = &[
    "expire",
    "expires",
    "expired",
    "expiry",
    "traffic",
    "reset",
    "bandwidth",
    "website",
    "support",
    "official site",
    "official website",
    "notice",
    "announcement",
    "telegram",
    "channel",
    "customer service",
    "renew",
    "renewal",
    "remaining traffic",
    "remaining data",
    "data usage",
];

fn normalized_ascii_words(text: &str) -> String {
    let lower = text.to_lowercase();
    let mut out = String::with_capacity(lower.len() + 2);
    out.push(' ');
    let mut last_space = true;
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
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

/// True when a node name is a subscription metadata/info row rather than a
/// forwarding node. Callers sink these rows to the bottom of lists, skip them
/// for default selection and exclude them from batch latency tests.
pub fn is_informational_node(name: &str) -> bool {
    let lower = name.to_lowercase();
    if INFORMATIONAL_CJK
        .iter()
        .any(|keyword| lower.contains(keyword))
    {
        return true;
    }
    let ascii = normalized_ascii_words(name);
    INFORMATIONAL_EN
        .iter()
        .any(|keyword| ascii.contains(&format!(" {keyword} ")))
}

#[cfg(test)]
mod tests {
    use super::is_informational_node;

    #[test]
    fn detects_real_airport_metadata_samples() {
        for name in [
            "官网：任意.快车.com",
            "永久流量:20.0G",
            "剩余流量：120GB",
            "距离下次重置还有 12 天",
            "套餐到期：2027-01-01",
            "过期时间：2027-01-01",
            "续费请访问官网",
            "失联备用网址：example.test",
            "TG群：@example",
            "电报频道：https://t.me/example",
            "Expire: 2026-12-31",
            "Traffic: 120 GB",
            "Reset in 12 days",
            "Bandwidth: 200 GB",
            "Website: example.test",
            "Support: help@example.test",
            "Customer Service",
            "Official Website",
            "Telegram Channel",
        ] {
            assert!(is_informational_node(name), "expected info row: {name}");
        }
    }

    #[test]
    fn keeps_regular_region_and_line_nodes_untouched() {
        for name in [
            "香港 01 | IEPL 专线",
            "Tokyo-15",
            "新加坡 02 · BGP Premium",
            "马来西亚·AWS",
            "印度·电信",
            "土耳其·直连",
            "意大利·直连",
            "法国·直连",
            "US 03 | Residential",
            "🇯🇵 Tokyo Edge",
            "德国 Frankfurt 01",
            "阿联酋 迪拜 01",
            "Hong Kong 01 | IPLC",
            "Remote Relay 02",
        ] {
            assert!(!is_informational_node(name), "regular node flagged: {name}");
        }
    }

    #[test]
    fn mixed_list_partition_keeps_regular_nodes_in_original_order() {
        let names = [
            "官网：任意.快车.com",
            "香港 01",
            "永久流量:20.0G",
            "东京 02",
            "剩余流量：120GB",
            "新加坡 03",
        ];
        let mut regular = Vec::new();
        let mut info = Vec::new();
        for name in names {
            if is_informational_node(name) {
                info.push(name);
            } else {
                regular.push(name);
            }
        }
        assert_eq!(regular, vec!["香港 01", "东京 02", "新加坡 03"]);
        assert_eq!(info.len(), 3);
    }
}
