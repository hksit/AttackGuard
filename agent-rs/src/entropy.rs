//! Shannon entropy of a buffer, in bits per byte (0 = constant, 8 = random/encrypted).
pub fn shannon(buf: &[u8]) -> f64 {
    if buf.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in buf {
        counts[b as usize] += 1;
    }
    let n = buf.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}

/// Bytes sampled from the start of a written file.
pub const SAMPLE: usize = 64 * 1024;

/// Entropy of the first SAMPLE bytes of a file; None when unreadable or too small to judge.
pub fn of_file(path: &std::path::Path) -> Option<f64> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = vec![0u8; SAMPLE];
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return None,
        }
    }
    if n < 512 {
        return None;
    }
    Some(shannon(&buf[..n]))
}

/// File types that are compressed by design, so high entropy is normal for them.
pub fn naturally_compressed(path: &std::path::Path) -> bool {
    const EXT: &[&str] = &[
        "zip", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "jpg", "jpeg", "png", "gif", "webp", "heic", "mp3", "mp4",
        "m4a", "mov", "mkv", "avi", "webm", "pdf", "docx", "xlsx", "pptx", "odt", "ods", "jar", "apk", "whl", "deb",
        "rpm", "pkg", "dmg", "msi", "cab", "iso", "woff", "woff2", "pack", "idx", "crx", "nupkg", "zstd", "lz4",
    ];
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| EXT.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon(&[0u8; 4096]), 0.0);
        let text = b"The quick brown fox jumps over the lazy dog. ".repeat(100);
        assert!(shannon(&text) < 5.0);
        let mut rnd = vec![0u8; 65536];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
        assert!(shannon(&rnd) > 7.9);
    }
}
