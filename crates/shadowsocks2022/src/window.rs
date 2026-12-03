//! RFC 6479 sliding-window replay filter for Shadowsocks 2022 UDP packet IDs.

const WINDOW_BITS: u64 = 2048;
/// Ring of 64-bit words larger than `WINDOW_BITS / 64` (32) so the highest
/// active block never aliases the lowest in-window block.
const RING_WORDS: usize = 64;
const RING_MASK: usize = RING_WORDS - 1;

pub(crate) struct PacketWindowFilter {
    initialized: bool,
    max_id: u64,
    bitmap: [u64; RING_WORDS],
}

impl PacketWindowFilter {
    pub(crate) fn new() -> Self {
        Self {
            initialized: false,
            max_id: 0,
            bitmap: [0; RING_WORDS],
        }
    }

    pub(crate) fn validate_packet_id(&mut self, packet_id: u64, limit: u64) -> bool {
        if packet_id >= limit {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.max_id = packet_id;
            let block = (packet_id >> 6) as usize & RING_MASK;
            self.bitmap[block] = 1u64 << (packet_id & 63);
            return true;
        }
        if packet_id > self.max_id {
            let old_block = self.max_id >> 6;
            let new_block = packet_id >> 6;
            let block_diff = new_block - old_block;
            if block_diff >= RING_WORDS as u64 {
                self.bitmap.fill(0);
            } else {
                for step in 1..=block_diff {
                    self.bitmap[(old_block + step) as usize & RING_MASK] = 0;
                }
            }
            self.max_id = packet_id;
            self.bitmap[new_block as usize & RING_MASK] |= 1u64 << (packet_id & 63);
            return true;
        }

        let diff = self.max_id - packet_id;
        if diff >= WINDOW_BITS {
            return false;
        }
        let block = (packet_id >> 6) as usize & RING_MASK;
        let bit = 1u64 << (packet_id & 63);
        if self.bitmap[block] & bit != 0 {
            return false;
        }
        self.bitmap[block] |= bit;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_zero_out_of_order_and_rejects_replays_and_stale_ids() {
        let mut filter = PacketWindowFilter::new();
        let limit = 100_000;

        assert!(filter.validate_packet_id(0, limit));
        assert!(!filter.validate_packet_id(0, limit));

        // Exact boundary of 2048-bit window.
        assert!(filter.validate_packet_id(2047, limit));
        assert!(!filter.validate_packet_id(0, limit));
        assert!(filter.validate_packet_id(1, limit));
        assert!(!filter.validate_packet_id(1, limit));

        // Advancing by 1 drops id 0 out of the window while keeping id 2 valid.
        assert!(filter.validate_packet_id(2048, limit));
        assert!(!filter.validate_packet_id(0, limit));
        assert!(filter.validate_packet_id(2, limit));
        assert!(!filter.validate_packet_id(2, limit));

        // Large jump resets the window cleanly.
        assert!(filter.validate_packet_id(50_000, limit));
        assert!(!filter.validate_packet_id(47_952, limit));
        assert!(filter.validate_packet_id(47_953, limit));
        assert!(!filter.validate_packet_id(47_953, limit));

        // At or above limit is always rejected.
        assert!(!filter.validate_packet_id(limit, limit));
        assert!(!filter.validate_packet_id(limit + 1, limit));
    }
}
