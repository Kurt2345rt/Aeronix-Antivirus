//! A QR code of a page's address, made on this PC (byte mode, error correction level M, every
//! size from 1 to 40), so no address is sent to a QR website.

/// Check words in each block, and the number of blocks, for sizes 1 to 40 at level M.
const CHECK: [usize; 40] = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28];
const BLOCKS: [usize; 40] = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49];

/// Modules left for words once the fixed patterns are drawn.
fn raw_modules(version: usize) -> usize {
    let mut n = (16 * version + 128) * version + 64;
    if version >= 2 {
        let align = version / 7 + 2;
        n -= (25 * align - 10) * align - 55;
        if version >= 7 {
            n -= 36;
        }
    }
    n
}

fn data_words(version: usize) -> usize {
    raw_modules(version) / 8 - CHECK[version - 1] * BLOCKS[version - 1]
}

/// Multiplication in the field QR codes use.
fn times(x: u8, y: u8) -> u8 {
    let mut z: u32 = 0;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x11D);
        z ^= u32::from((y >> i) & 1) * u32::from(x);
    }
    z as u8
}

/// Reed-Solomon check words for one block.
fn check_words(data: &[u8], count: usize) -> Vec<u8> {
    let mut divisor = vec![0u8; count];
    divisor[count - 1] = 1;
    let mut root = 1u8;
    for _ in 0..count {
        for j in 0..count {
            divisor[j] = times(divisor[j], root);
            if j + 1 < count {
                divisor[j] ^= divisor[j + 1];
            }
        }
        root = times(root, 2);
    }
    let mut rest = vec![0u8; count];
    for b in data {
        let factor = b ^ rest.remove(0);
        rest.push(0);
        for (r, d) in rest.iter_mut().zip(&divisor) {
            *r ^= times(*d, factor);
        }
    }
    rest
}

/// The text as data words: mode, length, the bytes, then filler.
fn payload(text: &[u8], version: usize) -> Vec<u8> {
    let mut bits: Vec<bool> = Vec::new();
    let mut put = |value: usize, length: usize| bits.extend((0..length).rev().map(|i| (value >> i) & 1 == 1));
    put(0b0100, 4);
    put(text.len(), if version <= 9 { 8 } else { 16 });
    for b in text {
        put(usize::from(*b), 8);
    }
    let room = data_words(version) * 8;
    bits.resize((bits.len() + 4).min(room), false);
    bits.resize(bits.len().div_ceil(8) * 8, false);
    let mut words: Vec<u8> = bits.chunks(8).map(|c| c.iter().fold(0, |a, b| a << 1 | u8::from(*b))).collect();
    for filler in [0xEC, 0x11].iter().cycle().take(data_words(version) - words.len()) {
        words.push(*filler);
    }
    words
}

/// Splits the words into blocks, adds the check words and weaves the blocks together.
fn weave(data: &[u8], version: usize) -> Vec<u8> {
    let (blocks, check) = (BLOCKS[version - 1], CHECK[version - 1]);
    let total = raw_modules(version) / 8;
    let short = blocks - total % blocks;
    let short_data = total / blocks - check;
    let mut rest = data;
    let parts: Vec<(&[u8], Vec<u8>)> = (0..blocks)
        .map(|i| {
            let (block, left) = rest.split_at(short_data + usize::from(i >= short));
            rest = left;
            (block, check_words(block, check))
        })
        .collect();
    let mut out = Vec::with_capacity(total);
    for i in 0..=short_data {
        out.extend(parts.iter().filter_map(|(d, _)| d.get(i)));
    }
    for i in 0..check {
        out.extend(parts.iter().map(|(_, c)| c[i]));
    }
    out
}

struct Grid {
    size: usize,
    dark: Vec<bool>,
    fixed: Vec<bool>,
}

impl Grid {
    fn set(&mut self, x: usize, y: usize, dark: bool) {
        self.dark[y * self.size + x] = dark;
        self.fixed[y * self.size + x] = true;
    }

    /// A square of rings, centred on (x, y): `lit` says which distances are dark.
    fn rings(&mut self, x: usize, y: usize, reach: isize, lit: impl Fn(isize) -> bool) {
        for dy in -reach..=reach {
            for dx in -reach..=reach {
                let (xx, yy) = (x as isize + dx, y as isize + dy);
                if (0..self.size as isize).contains(&xx) && (0..self.size as isize).contains(&yy) {
                    self.set(xx as usize, yy as usize, lit(dx.abs().max(dy.abs())));
                }
            }
        }
    }

    /// Which mask was used, and that this is level M, protected by its own check bits.
    fn format(&mut self, mask: u32) {
        let data = mask; // level M is 00
        let mut rest = data;
        for _ in 0..10 {
            rest = (rest << 1) ^ ((rest >> 9) * 0x537);
        }
        let bits = (data << 10 | rest) ^ 0x5412;
        let bit = |i: usize| (bits >> i) & 1 == 1;
        let size = self.size;
        for i in 0..=5 {
            self.set(8, i, bit(i));
        }
        self.set(8, 7, bit(6));
        self.set(8, 8, bit(7));
        self.set(7, 8, bit(8));
        for i in 9..15 {
            self.set(14 - i, 8, bit(i));
        }
        for i in 0..8 {
            self.set(size - 1 - i, 8, bit(i));
        }
        for i in 8..15 {
            self.set(8, size - 15 + i, bit(i));
        }
        self.set(8, size - 8, true);
    }

    fn patterns(&mut self, version: usize) {
        let size = self.size;
        for i in 0..size {
            self.set(6, i, i % 2 == 0);
            self.set(i, 6, i % 2 == 0);
        }
        for (x, y) in [(3, 3), (size - 4, 3), (3, size - 4)] {
            self.rings(x, y, 4, |d| d != 2 && d != 4);
        }
        if version >= 2 {
            let count = version / 7 + 2;
            let step = if version == 32 { 26 } else { (version * 4 + count * 2 + 1) / (count * 2 - 2) * 2 };
            let mut at: Vec<usize> = (0..count - 1).map(|i| size - 7 - i * step).collect();
            at.push(6);
            at.reverse();
            for (i, x) in at.iter().enumerate() {
                for (j, y) in at.iter().enumerate() {
                    if !((i == 0 && j == 0) || (i == 0 && j == count - 1) || (i == count - 1 && j == 0)) {
                        self.rings(*x, *y, 2, |d| d != 1);
                    }
                }
            }
        }
        self.format(0);
        if version >= 7 {
            let mut rest = version as u32;
            for _ in 0..12 {
                rest = (rest << 1) ^ ((rest >> 11) * 0x1F25);
            }
            let bits = (version as u32) << 12 | rest;
            for i in 0..18 {
                let dark = (bits >> i) & 1 == 1;
                let (a, b) = (size - 11 + i % 3, i / 3);
                self.set(a, b, dark);
                self.set(b, a, dark);
            }
        }
    }

    /// The words, in the zigzag from the bottom right.
    fn words(&mut self, words: &[u8]) {
        let size = self.size;
        let mut i = 0;
        let mut right = size as isize - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for step in 0..size {
                for j in 0..2 {
                    let x = (right - j) as usize;
                    let y = if (right + 1) & 2 == 0 { size - 1 - step } else { step };
                    if !self.fixed[y * size + x] && i < words.len() * 8 {
                        self.dark[y * size + x] = (words[i / 8] >> (7 - i % 8)) & 1 == 1;
                        i += 1;
                    }
                }
            }
            right -= 2;
        }
    }

    fn mask(&mut self, mask: u32) {
        for y in 0..self.size {
            for x in 0..self.size {
                let flip = match mask {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                if flip && !self.fixed[y * self.size + x] {
                    self.dark[y * self.size + x] ^= true;
                }
            }
        }
    }

    /// How hard a camera would find it: long runs, solid squares and an uneven dark share.
    fn penalty(&self) -> usize {
        let size = self.size;
        let at = |x: usize, y: usize| self.dark[y * size + x];
        let mut score = 0;
        for a in 0..size {
            for across in [true, false] {
                let mut run = 1;
                for b in 1..size {
                    let same = if across { at(b, a) == at(b - 1, a) } else { at(a, b) == at(a, b - 1) };
                    run = if same { run + 1 } else { 1 };
                    score += match run {
                        5 => 3,
                        n if n > 5 => 1,
                        _ => 0,
                    };
                }
            }
        }
        for y in 0..size - 1 {
            for x in 0..size - 1 {
                if at(x, y) == at(x + 1, y) && at(x, y) == at(x, y + 1) && at(x, y) == at(x + 1, y + 1) {
                    score += 3;
                }
            }
        }
        let dark = self.dark.iter().filter(|d| **d).count();
        score + (dark * 20).abs_diff(size * size * 10) / (size * size) * 10
    }
}

/// The smallest QR code that holds the text, or None when it is too long for any.
fn encode(text: &[u8]) -> Option<Grid> {
    let version = (1..=40).find(|v| 4 + if *v <= 9 { 8 } else { 16 } + text.len() * 8 <= data_words(*v) * 8)?;
    let size = version * 4 + 17;
    let mut grid = Grid { size, dark: vec![false; size * size], fixed: vec![false; size * size] };
    grid.patterns(version);
    grid.words(&weave(&payload(text, version), version));
    let best = (0..8)
        .min_by_key(|m| {
            grid.mask(*m);
            grid.format(*m);
            let score = grid.penalty();
            grid.mask(*m); // the same mask again takes it off
            score
        })
        .unwrap_or(0);
    grid.mask(best);
    grid.format(best);
    Some(grid)
}

/// The code as a picture, black on white with the quiet border cameras need.
pub fn svg(text: &str) -> Option<String> {
    let grid = encode(text.as_bytes())?;
    let mut path = String::new();
    for y in 0..grid.size {
        for x in 0..grid.size {
            if grid.dark[y * grid.size + x] {
                path.push_str(&format!("M{} {}h1v1h-1z", x + 4, y + 4));
            }
        }
    }
    let side = grid.size + 8;
    Some(format!("<svg viewBox='0 0 {side} {side}' shape-rendering='crispEdges'><rect width='{side}' height='{side}' fill='#fff'/><path d='{path}' fill='#000'/></svg>"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The published number of data words for every size at level M: checks both tables.
    #[test]
    fn capacities_match_the_standard() {
        let published = [16, 28, 44, 64, 86, 108, 124, 154, 182, 216, 254, 290, 334, 365, 415, 453, 507, 563, 627, 669, 714, 782, 860, 914, 1000, 1062, 1128, 1193, 1267, 1373, 1455, 1541, 1631, 1725, 1812, 1914, 1992, 2102, 2216, 2334];
        for (i, words) in published.iter().enumerate() {
            assert_eq!(data_words(i + 1), *words, "size {}", i + 1);
        }
    }

    /// The worked example every QR tutorial uses ("HELLO WORLD", size 1, level M).
    #[test]
    fn check_words_match_a_published_example() {
        let data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17];
        assert_eq!(check_words(&data, 10), [196, 35, 39, 119, 235, 215, 231, 226, 93, 23]);
    }

    #[test]
    fn sizes_grow_with_the_text() {
        assert_eq!(encode(b"https://a.io").unwrap().size, 21);
        assert_eq!(encode(&[b'a'; 200]).unwrap().size, 57);
        assert!(encode(&[b'a'; 3000]).is_none());
    }
}
