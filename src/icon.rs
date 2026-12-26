//! The icon of the program: a hardware key with its touch pad lit.
//!
//! It is described once, as a few shapes, and from that description come
//! both the pixels a window system is given and the SVG file a desktop
//! entry points to: the two cannot drift apart, and there is no picture
//! file to carry around.

/// The side of the square the shapes are laid out in.
const UNIT: f32 = 64.0;

#[derive(Clone, Copy)]
struct Shape {
    /// Left, top, right, bottom.
    rect: [f32; 4],
    /// Corner radius; half the side makes a circle.
    radius: f32,
    /// Red, green, blue.
    color: [u8; 3],
}

const fn rect(rect: [f32; 4], radius: f32, color: [u8; 3]) -> Shape {
    Shape {
        rect,
        radius,
        color,
    }
}

const fn circle(x: f32, y: f32, r: f32, color: [u8; 3]) -> Shape {
    rect([x - r, y - r, x + r, y + r], r, color)
}

const TILE: [u8; 3] = [0x1b, 0x2a, 0x3a];
const BODY: [u8; 3] = [0xe8, 0xed, 0xf2];
const PLUG: [u8; 3] = [0x9a, 0xa7, 0xb4];
const GOLD: [u8; 3] = [0xf5, 0xb3, 0x01];
const GLOW: [u8; 3] = [0xff, 0xdd, 0x66];

/// From the back to the front.
const SHAPES: [Shape; 6] = [
    rect([2.0, 2.0, 62.0, 62.0], 14.0, TILE),
    // The plug, then the body over its upper end.
    rect([25.0, 44.0, 39.0, 58.0], 2.0, PLUG),
    rect([20.0, 7.0, 44.0, 50.0], 7.0, BODY),
    // The hole for a key ring.
    circle(32.0, 15.0, 3.0, TILE),
    // The touch pad.
    circle(32.0, 33.0, 9.0, GOLD),
    circle(32.0, 33.0, 5.0, GLOW),
];

impl Shape {
    fn contains(&self, x: f32, y: f32) -> bool {
        let [left, top, right, bottom] = self.rect;
        // Distance to the rectangle that is left when the corners are cut.
        let dx = (left + self.radius - x)
            .max(x - (right - self.radius))
            .max(0.0);
        let dy = (top + self.radius - y)
            .max(y - (bottom - self.radius))
            .max(0.0);
        x >= left
            && x <= right
            && y >= top
            && y <= bottom
            && dx * dx + dy * dy <= self.radius * self.radius
    }
}

/// The icon as `size` × `size` pixels: red, green, blue and opacity, a byte
/// each, row by row.
pub fn rgba(size: u32) -> Vec<u8> {
    // Points looked at inside each pixel, per side: smooth edges.
    const SAMPLES: u32 = 4;
    let step = UNIT / (size * SAMPLES) as f32;
    let mut pixels = Vec::with_capacity((size * size * 4) as usize);
    for row in 0..size {
        for column in 0..size {
            let mut sum = [0u32; 3];
            let mut covered = 0u32;
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let x = ((column * SAMPLES + sx) as f32 + 0.5) * step;
                    let y = ((row * SAMPLES + sy) as f32 + 0.5) * step;
                    if let Some(shape) = SHAPES.iter().rev().find(|shape| shape.contains(x, y)) {
                        covered += 1;
                        for (sum, part) in sum.iter_mut().zip(shape.color) {
                            *sum += u32::from(part);
                        }
                    }
                }
            }
            // The colour of the covered part; how much is covered is the opacity.
            pixels.extend(sum.map(|sum| (sum / covered.max(1)) as u8));
            pixels.push((covered * 255 / (SAMPLES * SAMPLES)) as u8);
        }
    }
    pixels
}

/// The same icon as an SVG document.
pub fn svg() -> String {
    let mut out =
        format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {UNIT} {UNIT}\">\n");
    for shape in SHAPES {
        let [left, top, right, bottom] = shape.rect;
        let [r, g, b] = shape.color;
        out.push_str(&format!(
            "  <rect x=\"{left}\" y=\"{top}\" width=\"{}\" height=\"{}\" rx=\"{}\" fill=\"#{r:02x}{g:02x}{b:02x}\"/>\n",
            right - left,
            bottom - top,
            shape.radius,
        ));
    }
    out.push_str("</svg>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(pixels: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let at = ((y * size + x) * 4) as usize;
        pixels[at..at + 4].try_into().unwrap()
    }

    #[test]
    fn picture_has_the_asked_size_and_clear_corners() {
        for size in [16, 64, 256] {
            let pixels = rgba(size);
            assert_eq!(pixels.len(), (size * size * 4) as usize);
            // The tile has round corners: the very corner shows through.
            assert_eq!(pixel(&pixels, size, 0, 0)[3], 0);
            assert_eq!(pixel(&pixels, size, size - 1, size - 1)[3], 0);
        }
    }

    #[test]
    fn touch_pad_is_in_the_middle_of_the_key() {
        let size = 64;
        let pixels = rgba(size);
        assert_eq!(
            pixel(&pixels, size, 32, 33),
            [GLOW[0], GLOW[1], GLOW[2], 255]
        );
        assert_eq!(
            pixel(&pixels, size, 32, 40),
            [GOLD[0], GOLD[1], GOLD[2], 255]
        );
        assert_eq!(
            pixel(&pixels, size, 32, 46),
            [BODY[0], BODY[1], BODY[2], 255]
        );
        assert_eq!(
            pixel(&pixels, size, 8, 32),
            [TILE[0], TILE[1], TILE[2], 255]
        );
    }

    /// Not a check: writes the pixels for a human to look at, when
    /// `YKH_SNAPSHOT_DIR` names a directory.
    #[test]
    fn draw_for_inspection() {
        if let Some(dir) = std::env::var_os("YKH_SNAPSHOT_DIR") {
            for size in [32, 256] {
                let path = std::path::Path::new(&dir).join(format!("icon-{size}.rgba"));
                std::fs::write(path, rgba(size)).unwrap();
            }
        }
    }

    #[test]
    fn svg_draws_every_shape() {
        let svg = svg();
        assert_eq!(svg.matches("<rect ").count(), SHAPES.len());
        assert!(svg.contains("fill=\"#f5b301\""));
        assert!(svg.starts_with("<svg ") && svg.trim_end().ends_with("</svg>"));
    }
}
