use std::fs;
use std::path::Path;

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

/// Pictures wider than this are made smaller while they are read.
const PREVIEW_WIDTH: usize = 640;

/// Reads the uncompressed 24 or 32 bit BMP that `pntview --headless-dump` writes.
pub fn load(path: &Path) -> Option<Image> {
    let data = fs::read(path).ok()?;
    let (width, height, pixels) = decode(&data)?;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(width as u32, height as u32);
    buf.make_mut_slice().copy_from_slice(&pixels);
    Some(Image::from_rgba8(buf))
}

fn decode(data: &[u8]) -> Option<(usize, usize, Vec<Rgba8Pixel>)> {
    if data.len() < 54 || &data[0..2] != b"BM" {
        return None;
    }
    let offset = u32::from_le_bytes(data[10..14].try_into().ok()?) as usize;
    let width = i32::from_le_bytes(data[18..22].try_into().ok()?);
    let raw_height = i32::from_le_bytes(data[22..26].try_into().ok()?);
    let bits = u16::from_le_bytes(data[28..30].try_into().ok()?);
    if width <= 0 || raw_height == 0 || (bits != 32 && bits != 24) {
        return None;
    }
    let width = width as usize;
    let height = raw_height.unsigned_abs() as usize;
    let top_down = raw_height < 0;
    let bytes = bits as usize / 8;
    let stride = width.checked_mul(bytes)?.checked_add(3)? & !3;
    if stride.checked_mul(height)?.checked_add(offset)? > data.len() {
        return None;
    }

    // Each pixel of the result is the average of a block, so that small text stays readable as a shape.
    let block = width.div_ceil(PREVIEW_WIDTH).min(height);
    let (out_w, out_h) = (width / block, height / block);
    let mut out = Vec::with_capacity(out_w * out_h);
    for y in 0..out_h {
        for x in 0..out_w {
            let mut sum = [0usize; 3];
            for sy in y * block..(y + 1) * block {
                let row = if top_down { sy } else { height - 1 - sy };
                for sx in x * block..(x + 1) * block {
                    let at = offset + row * stride + sx * bytes;
                    for (s, &v) in sum.iter_mut().zip(&data[at..at + 3]) {
                        *s += v as usize;
                    }
                }
            }
            let n = block * block;
            out.push(Rgba8Pixel::new((sum[2] / n) as u8, (sum[1] / n) as u8, (sum[0] / n) as u8, 255));
        }
    }
    Some((out_w, out_h, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bmp(width: i32, height: i32, pixel: impl Fn(i32, i32) -> [u8; 4]) -> Vec<u8> {
        let mut d = vec![0u8; 54];
        d[0..2].copy_from_slice(b"BM");
        d[10..14].copy_from_slice(&54u32.to_le_bytes());
        d[18..22].copy_from_slice(&width.to_le_bytes());
        d[22..26].copy_from_slice(&height.to_le_bytes());
        d[28..30].copy_from_slice(&32u16.to_le_bytes());
        for y in 0..height.abs() {
            for x in 0..width {
                d.extend_from_slice(&pixel(x, y));
            }
        }
        d
    }

    #[test]
    fn small_pictures_keep_their_size_and_colours() {
        let rows = |_, y| if y == 0 { [1, 2, 3, 0] } else { [4, 5, 6, 0] };
        let (w, h, px) = decode(&bmp(2, -2, rows)).unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(px[0], Rgba8Pixel::new(3, 2, 1, 255));
        // The same rows in a file that is stored from the bottom up.
        let (_, _, px) = decode(&bmp(2, 2, rows)).unwrap();
        assert_eq!(px[0], Rgba8Pixel::new(6, 5, 4, 255));
    }

    #[test]
    fn large_pictures_shrink_to_averages() {
        let (w, h, px) = decode(&bmp(1280, -4, |x, _| if x % 2 == 0 { [0; 4] } else { [200; 4] })).unwrap();
        assert_eq!((w, h), (640, 2));
        assert_eq!(px[0], Rgba8Pixel::new(100, 100, 100, 255));
    }

    #[test]
    fn broken_files_are_refused() {
        assert!(decode(b"BM").is_none());
        let mut cut = bmp(8, 8, |_, _| [0; 4]);
        cut.truncate(100);
        assert!(decode(&cut).is_none());
    }
}
