use crate::req_res::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastSeen {
    Online,
    Minutes(u8),
    Hours(u8),
    Days(u8),
    LongAgo,
}

const LONG_AGO_CODE: u8 = 255;

// 0 = online, 1..=59 = minutes, 60..=82 = 1..=23 hours,
// 83..=254 = 1..=172 days, 255 = long ago (>172 days).
pub fn encode_last_seen(now_ms: Timestamp, last_seen_ms: Timestamp) -> u8 {
    let delta_ms = now_ms.saturating_sub(last_seen_ms);
    let mins = delta_ms / 60_000;
    if mins == 0 {
        return 0;
    }
    if mins < 60 {
        return mins as u8;
    }
    let hours = mins / 60;
    if hours < 24 {
        return 59 + hours as u8;
    }
    let days = hours / 24;
    if days > 172 {
        return LONG_AGO_CODE;
    }
    82 + days as u8
}

pub fn decode_last_seen(code: u8) -> LastSeen {
    match code {
        0 => LastSeen::Online,
        m @ 1..=59 => LastSeen::Minutes(m),
        h @ 60..=82 => LastSeen::Hours(h - 59),
        LONG_AGO_CODE => LastSeen::LongAgo,
        d => LastSeen::Days(d - 82),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN_MS: u64 = 60_000;
    const HOUR_MS: u64 = 60 * MIN_MS;
    const DAY_MS: u64 = 24 * HOUR_MS;

    fn enc(delta_ms: u64) -> u8 {
        encode_last_seen(delta_ms, 0)
    }

    #[test]
    fn online_band_edges() {
        // 0ms in
        assert_eq!(enc(0), 0);
        // last ms still inside the band (1 min - 1 ms)
        assert_eq!(enc(MIN_MS - 1), 0);
        // first ms past the band crosses into Minutes(1)
        assert_eq!(enc(MIN_MS), 1);
        assert!(matches!(decode_last_seen(0), LastSeen::Online));
    }

    #[test]
    fn minutes_band_edges() {
        // lower edge: exactly 1 min
        assert_eq!(enc(MIN_MS), 1);
        // last ms still inside Minutes(1)
        assert_eq!(enc(2 * MIN_MS - 1), 1);
        // last ms still inside Minutes(59) — i.e. 1 hour - 1 ms
        assert_eq!(enc(HOUR_MS - 1), 59);
        // first ms past the band crosses into Hours(1)
        assert_eq!(enc(HOUR_MS), 60);
        assert!(matches!(decode_last_seen(1), LastSeen::Minutes(1)));
        assert!(matches!(decode_last_seen(59), LastSeen::Minutes(59)));
    }

    #[test]
    fn hours_band_edges() {
        // lower edge: exactly 1 hour
        assert_eq!(enc(HOUR_MS), 60);
        // last ms still inside Hours(1)
        assert_eq!(enc(2 * HOUR_MS - 1), 60);
        // last ms still inside Hours(23) — i.e. 1 day - 1 ms
        assert_eq!(enc(DAY_MS - 1), 82);
        // first ms past the band crosses into Days(1)
        assert_eq!(enc(DAY_MS), 83);
        assert!(matches!(decode_last_seen(60), LastSeen::Hours(1)));
        assert!(matches!(decode_last_seen(82), LastSeen::Hours(23)));
    }

    #[test]
    fn days_band_edges() {
        // lower edge: exactly 1 day
        assert_eq!(enc(DAY_MS), 83);
        // last ms still inside Days(1)
        assert_eq!(enc(2 * DAY_MS - 1), 83);
        // first ms inside Days(2)
        assert_eq!(enc(2 * DAY_MS), 84);
        // last ms still inside Days(172) — i.e. 173 days - 1 ms
        assert_eq!(enc(173 * DAY_MS - 1), 254);
        // first ms past the band crosses into LongAgo
        assert_eq!(enc(173 * DAY_MS), 255);
        assert!(matches!(decode_last_seen(83), LastSeen::Days(1)));
        assert!(matches!(decode_last_seen(254), LastSeen::Days(172)));
    }

    #[test]
    fn long_ago_band_edges() {
        // lower edge: exactly 173 days
        assert_eq!(enc(173 * DAY_MS), 255);
        // way past
        assert_eq!(enc(9999 * DAY_MS), 255);
        // u64 saturation
        assert_eq!(enc(u64::MAX), 255);
        assert!(matches!(decode_last_seen(255), LastSeen::LongAgo));
    }

    #[test]
    fn future_clamps_to_online() {
        assert_eq!(encode_last_seen(0, MIN_MS), 0);
    }
}
