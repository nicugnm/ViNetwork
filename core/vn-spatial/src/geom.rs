// SPDX-License-Identifier: MIT OR Apache-2.0
//! Planar geometry for map data: points, axis-aligned boxes and simple polygons, all in metres (f64).
//!
//! Map data is operator-authored, so every constructor validates (finite coordinates, bounded vertex counts, simple
//! polygons) and returns [`GeomError`] instead of panicking. Positions from the network arrive as [`vn_types::Vec3`]
//! (f32, finite by decoding) and are widened to f64 here.
//!
//! **Boundary rule.** [`Polygon::contains`] uses the half-open crossing-number rule: a point on an edge shared by two
//! adjacent polygons belongs to exactly one of them (the one to its right or above). R1 ("every playable point is in
//! exactly one Region", contracts §2.1) relies on it.

use vn_types::Vec3;

/// Largest absolute coordinate accepted in map data (metres). `[INVENTED]` bound: 1,000 km, far beyond any map, so
/// that products of coordinates stay exact enough in f64.
pub const MAX_COORD: f64 = 1.0e6;

/// Largest vertex count of one polygon. `[INVENTED]` bound for operator data.
pub const MAX_POLYGON_VERTICES: usize = 4096;

/// A geometry value failed validation.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum GeomError {
    /// A coordinate was NaN, infinite or beyond [`MAX_COORD`].
    #[error("coordinate out of range or not finite")]
    BadCoordinate,
    /// A polygon had fewer than 3 or more than [`MAX_POLYGON_VERTICES`] vertices.
    #[error("polygon has {0} vertices (allowed 3..={MAX_POLYGON_VERTICES})")]
    VertexCount(usize),
    /// Two consecutive vertices are equal.
    #[error("polygon has a repeated vertex at index {0}")]
    RepeatedVertex(usize),
    /// Two non-adjacent edges intersect.
    #[error("polygon is not simple: edges {0} and {1} intersect")]
    SelfIntersecting(usize, usize),
    /// The polygon's area is below 1 m².
    #[error("polygon area is degenerate")]
    Degenerate,
    /// A box had `min > max` on an axis.
    #[error("box is inverted")]
    InvertedBox,
}

/// A point in the horizontal plane (east, north), metres.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Vec2 {
    /// East (m).
    pub x: f64,
    /// North (m).
    pub y: f64,
}

impl Vec2 {
    /// A point from components (unchecked).
    pub const fn new(x: f64, y: f64) -> Self {
        Self { x, y }
    }
    /// The horizontal projection of a world position.
    pub fn from_vec3(v: Vec3) -> Self {
        Self {
            x: f64::from(v.x),
            y: f64::from(v.y),
        }
    }
    /// True if both components are finite and within [`MAX_COORD`].
    pub fn is_valid(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.x.abs() <= MAX_COORD
            && self.y.abs() <= MAX_COORD
    }
    /// Squared distance.
    pub fn distance_squared(self, o: Vec2) -> f64 {
        let dx = self.x - o.x;
        let dy = self.y - o.y;
        dx * dx + dy * dy
    }
}

/// An axis-aligned box `[min, max]` in the horizontal plane.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Aabb {
    /// Lower-left corner.
    pub min: Vec2,
    /// Upper-right corner.
    pub max: Vec2,
}

impl Aabb {
    /// Validates `min ≤ max` and finite coordinates.
    pub fn new(min: Vec2, max: Vec2) -> Result<Self, GeomError> {
        if !min.is_valid() || !max.is_valid() {
            return Err(GeomError::BadCoordinate);
        }
        if min.x > max.x || min.y > max.y {
            return Err(GeomError::InvertedBox);
        }
        Ok(Self { min, max })
    }
    /// Width (east-west extent).
    pub fn width(&self) -> f64 {
        self.max.x - self.min.x
    }
    /// Height (north-south extent).
    pub fn height(&self) -> f64 {
        self.max.y - self.min.y
    }
    /// Closed containment test (edges included).
    pub fn contains_closed(&self, p: Vec2) -> bool {
        p.x >= self.min.x && p.x <= self.max.x && p.y >= self.min.y && p.y <= self.max.y
    }
    /// Half-open containment `[min, max)`, so adjacent boxes of a partition never both contain a point.
    pub fn contains_half_open(&self, p: Vec2) -> bool {
        p.x >= self.min.x && p.x < self.max.x && p.y >= self.min.y && p.y < self.max.y
    }
    /// The box grown by `margin` metres on every side (`margin ≥ 0`; negative values are treated as 0).
    pub fn dilated(&self, margin: f64) -> Aabb {
        let m = if margin.is_finite() && margin > 0.0 {
            margin
        } else {
            0.0
        };
        Aabb {
            min: Vec2::new(self.min.x - m, self.min.y - m),
            max: Vec2::new(self.max.x + m, self.max.y + m),
        }
    }
    /// Squared distance from `p` to the closed box (0 inside).
    pub fn distance_squared(&self, p: Vec2) -> f64 {
        let dx = if p.x < self.min.x {
            self.min.x - p.x
        } else if p.x > self.max.x {
            p.x - self.max.x
        } else {
            0.0
        };
        let dy = if p.y < self.min.y {
            self.min.y - p.y
        } else if p.y > self.max.y {
            p.y - self.max.y
        } else {
            0.0
        };
        dx * dx + dy * dy
    }
    /// True if the closed boxes overlap or touch.
    pub fn intersects(&self, o: &Aabb) -> bool {
        self.min.x <= o.max.x
            && o.min.x <= self.max.x
            && self.min.y <= o.max.y
            && o.min.y <= self.max.y
    }
    /// The smallest box containing both.
    pub fn union(&self, o: &Aabb) -> Aabb {
        Aabb {
            min: Vec2::new(self.min.x.min(o.min.x), self.min.y.min(o.min.y)),
            max: Vec2::new(self.max.x.max(o.max.x), self.max.y.max(o.max.y)),
        }
    }
    /// The four corners, counter-clockwise from `min`.
    pub fn corners(&self) -> [Vec2; 4] {
        [
            self.min,
            Vec2::new(self.max.x, self.min.y),
            self.max,
            Vec2::new(self.min.x, self.max.y),
        ]
    }
}

/// A validated simple polygon (no self-intersections, ≥3 vertices, area ≥ 1 m²). Orientation is free.
#[derive(Debug, Clone, PartialEq)]
pub struct Polygon {
    vertices: Vec<Vec2>,
    bbox: Aabb,
    area: f64,
}

impl Polygon {
    /// Validates `vertices` (implicitly closed: the last vertex connects to the first).
    pub fn new(vertices: Vec<Vec2>) -> Result<Self, GeomError> {
        let n = vertices.len();
        if !(3..=MAX_POLYGON_VERTICES).contains(&n) {
            return Err(GeomError::VertexCount(n));
        }
        if vertices.iter().any(|v| !v.is_valid()) {
            return Err(GeomError::BadCoordinate);
        }
        for (i, (a, b)) in edges(&vertices).enumerate() {
            if a == b {
                return Err(GeomError::RepeatedVertex(i));
            }
        }
        // O(n²) simplicity check: operator data, validated once at load.
        for (i, (a, b)) in edges(&vertices).enumerate() {
            for (j, (c, d)) in edges(&vertices).enumerate().skip(i.saturating_add(1)) {
                let adjacent = j == i.saturating_add(1) || (i == 0 && j == n.saturating_sub(1));
                if adjacent {
                    // Adjacent edges share exactly one vertex; they may only overlap if collinear and folding back.
                    if collinear_overlap(a, b, c, d) {
                        return Err(GeomError::SelfIntersecting(i, j));
                    }
                    continue;
                }
                if segments_intersect(a, b, c, d) {
                    return Err(GeomError::SelfIntersecting(i, j));
                }
            }
        }
        let area = signed_area(&vertices).abs();
        if area < 1.0 {
            return Err(GeomError::Degenerate);
        }
        let mut bbox = Aabb {
            min: Vec2::new(f64::INFINITY, f64::INFINITY),
            max: Vec2::new(f64::NEG_INFINITY, f64::NEG_INFINITY),
        };
        for v in &vertices {
            bbox.min.x = bbox.min.x.min(v.x);
            bbox.min.y = bbox.min.y.min(v.y);
            bbox.max.x = bbox.max.x.max(v.x);
            bbox.max.y = bbox.max.y.max(v.y);
        }
        Ok(Self {
            vertices,
            bbox,
            area,
        })
    }

    /// An axis-aligned rectangle as a polygon.
    pub fn rect(b: Aabb) -> Result<Self, GeomError> {
        Self::new(b.corners().to_vec())
    }

    /// The vertices.
    pub fn vertices(&self) -> &[Vec2] {
        &self.vertices
    }
    /// The bounding box.
    pub fn bbox(&self) -> Aabb {
        self.bbox
    }
    /// The (unsigned) area in m².
    pub fn area(&self) -> f64 {
        self.area
    }

    /// Half-open crossing-number containment (see the module docs for the boundary rule).
    pub fn contains(&self, p: Vec2) -> bool {
        if !self.bbox.contains_closed(p) {
            return false;
        }
        let mut inside = false;
        for (a, b) in edges(&self.vertices) {
            if (a.y > p.y) != (b.y > p.y) {
                // The edge straddles the horizontal line through p; a.y != b.y here, so the division is safe.
                let x_int = a.x + (p.y - a.y) * (b.x - a.x) / (b.y - a.y);
                if p.x < x_int {
                    inside = !inside;
                }
            }
        }
        inside
    }

    /// True if `p` lies on an edge (within `eps` metres).
    pub fn on_boundary(&self, p: Vec2, eps: f64) -> bool {
        edges(&self.vertices).any(|(a, b)| point_segment_distance_squared(p, a, b) <= eps * eps)
    }

    /// True if the closed polygon and the closed box share at least one point.
    pub fn intersects_box(&self, b: &Aabb) -> bool {
        if !self.bbox.intersects(b) {
            return false;
        }
        if self.vertices.iter().any(|v| b.contains_closed(*v)) {
            return true;
        }
        let corners = b.corners();
        if corners
            .iter()
            .any(|c| self.contains(*c) || self.on_boundary(*c, 1e-9))
        {
            return true;
        }
        let box_edges = [
            (corners[0], corners[1]),
            (corners[1], corners[2]),
            (corners[2], corners[3]),
            (corners[3], corners[0]),
        ];
        edges(&self.vertices).any(|(a, c)| {
            box_edges
                .iter()
                .any(|(p, q)| segments_intersect(a, c, *p, *q))
        })
    }

    /// True if the interiors of two polygons overlap (shared edges and touching vertices do not count).
    ///
    /// Exact for simple polygons: interiors overlap iff two edges cross properly, or an edge midpoint or vertex of one
    /// lies strictly inside the other, or the polygons coincide.
    pub fn interiors_overlap(&self, o: &Polygon) -> bool {
        if !self.bbox.intersects(&o.bbox) {
            return false;
        }
        for (a, b) in edges(&self.vertices) {
            for (c, d) in edges(&o.vertices) {
                if segments_cross_properly(a, b, c, d) {
                    return true;
                }
            }
        }
        let strictly_inside =
            |p: Vec2, poly: &Polygon| poly.contains(p) && !poly.on_boundary(p, 1e-6);
        let probes = |poly: &Polygon| -> Vec<Vec2> {
            let mut v: Vec<Vec2> = poly.vertices.clone();
            v.extend(
                edges(&poly.vertices).map(|(a, b)| Vec2::new((a.x + b.x) * 0.5, (a.y + b.y) * 0.5)),
            );
            v
        };
        if probes(self).into_iter().any(|p| strictly_inside(p, o)) {
            return true;
        }
        if probes(o).into_iter().any(|p| strictly_inside(p, self)) {
            return true;
        }
        // Same vertex set (in any rotation or orientation) means the same region twice.
        self.area > 0.0
            && (self.area - o.area).abs() < 1e-6
            && self.vertices.len() == o.vertices.len()
            && self.vertices.iter().all(|v| o.vertices.contains(v))
    }
}

/// Iterator over the closed edge list `(v[i], v[i+1 mod n])`.
pub(crate) fn edges(v: &[Vec2]) -> impl Iterator<Item = (Vec2, Vec2)> + '_ {
    v.iter()
        .zip(v.iter().skip(1).chain(v.iter().take(1)))
        .map(|(a, b)| (*a, *b))
}

fn signed_area(v: &[Vec2]) -> f64 {
    edges(v).map(|(a, b)| a.x * b.y - b.x * a.y).sum::<f64>() * 0.5
}

fn orient(a: Vec2, b: Vec2, c: Vec2) -> f64 {
    (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x)
}

fn on_segment(a: Vec2, b: Vec2, p: Vec2) -> bool {
    p.x >= a.x.min(b.x) && p.x <= a.x.max(b.x) && p.y >= a.y.min(b.y) && p.y <= a.y.max(b.y)
}

/// Closed segment intersection (touching counts).
pub(crate) fn segments_intersect(a: Vec2, b: Vec2, c: Vec2, d: Vec2) -> bool {
    let d1 = orient(c, d, a);
    let d2 = orient(c, d, b);
    let d3 = orient(a, b, c);
    let d4 = orient(a, b, d);
    if ((d1 > 0.0 && d2 < 0.0) || (d1 < 0.0 && d2 > 0.0))
        && ((d3 > 0.0 && d4 < 0.0) || (d3 < 0.0 && d4 > 0.0))
    {
        return true;
    }
    (d1 == 0.0 && on_segment(c, d, a))
        || (d2 == 0.0 && on_segment(c, d, b))
        || (d3 == 0.0 && on_segment(a, b, c))
        || (d4 == 0.0 && on_segment(a, b, d))
}

/// Proper crossing: the segments intersect at a single point interior to both.
fn segments_cross_properly(a: Vec2, b: Vec2, c: Vec2, d: Vec2) -> bool {
    let d1 = orient(c, d, a);
    let d2 = orient(c, d, b);
    let d3 = orient(a, b, c);
    let d4 = orient(a, b, d);
    ((d1 > 0.0 && d2 < 0.0) || (d1 < 0.0 && d2 > 0.0))
        && ((d3 > 0.0 && d4 < 0.0) || (d3 < 0.0 && d4 > 0.0))
}

/// Adjacent edges `(a,b)` and `(c,d)` share a vertex; they overlap only if collinear and folding back.
fn collinear_overlap(a: Vec2, b: Vec2, c: Vec2, d: Vec2) -> bool {
    if orient(a, b, c) != 0.0 || orient(a, b, d) != 0.0 {
        return false;
    }
    // Shared vertex is b == c (or d == a for the wrap-around pair). Fold-back means the far ends lie on the same side.
    let (shared, p, q) = if b == c {
        (b, a, d)
    } else if d == a {
        (a, b, c)
    } else {
        return false;
    };
    let dot = (p.x - shared.x) * (q.x - shared.x) + (p.y - shared.y) * (q.y - shared.y);
    dot > 0.0
}

fn point_segment_distance_squared(p: Vec2, a: Vec2, b: Vec2) -> f64 {
    let abx = b.x - a.x;
    let aby = b.y - a.y;
    let len2 = abx * abx + aby * aby;
    if len2 <= 0.0 {
        return p.distance_squared(a);
    }
    let t = (((p.x - a.x) * abx + (p.y - a.y) * aby) / len2).clamp(0.0, 1.0);
    p.distance_squared(Vec2::new(a.x + t * abx, a.y + t * aby))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sq(x0: f64, y0: f64, x1: f64, y1: f64) -> Polygon {
        Polygon::rect(Aabb::new(Vec2::new(x0, y0), Vec2::new(x1, y1)).unwrap()).unwrap()
    }

    #[test]
    fn rejects_bad_polygons() {
        assert_eq!(
            Polygon::new(vec![Vec2::new(0.0, 0.0), Vec2::new(1.0, 0.0)]),
            Err(GeomError::VertexCount(2))
        );
        let bow = vec![
            Vec2::new(0.0, 0.0),
            Vec2::new(10.0, 10.0),
            Vec2::new(10.0, 0.0),
            Vec2::new(0.0, 10.0),
        ];
        assert!(matches!(
            Polygon::new(bow),
            Err(GeomError::SelfIntersecting(_, _))
        ));
        let nan = vec![
            Vec2::new(0.0, 0.0),
            Vec2::new(f64::NAN, 0.0),
            Vec2::new(0.0, 1.0),
        ];
        assert_eq!(Polygon::new(nan), Err(GeomError::BadCoordinate));
        let line = vec![
            Vec2::new(0.0, 0.0),
            Vec2::new(5.0, 0.0),
            Vec2::new(10.0, 0.0),
        ];
        assert!(Polygon::new(line).is_err());
        let dup = vec![
            Vec2::new(0.0, 0.0),
            Vec2::new(0.0, 0.0),
            Vec2::new(10.0, 0.0),
            Vec2::new(0.0, 10.0),
        ];
        assert_eq!(Polygon::new(dup), Err(GeomError::RepeatedVertex(0)));
    }

    #[test]
    fn shared_edge_points_belong_to_exactly_one() {
        let a = sq(0.0, 0.0, 10.0, 10.0);
        let b = sq(10.0, 0.0, 20.0, 10.0);
        let c = sq(0.0, 10.0, 10.0, 20.0);
        for p in [
            Vec2::new(10.0, 5.0),
            Vec2::new(5.0, 10.0),
            Vec2::new(10.0, 0.5),
        ] {
            let n = [&a, &b, &c].iter().filter(|poly| poly.contains(p)).count();
            assert_eq!(n, 1, "{p:?}");
        }
        assert!(!a.interiors_overlap(&b));
        assert!(a.interiors_overlap(&sq(5.0, 5.0, 15.0, 15.0)));
        assert!(a.interiors_overlap(&a.clone()));
        assert!(a.interiors_overlap(&sq(2.0, 2.0, 3.0, 3.0)));
    }

    #[test]
    fn concave_polygon_contains() {
        // An L shape.
        let l = Polygon::new(vec![
            Vec2::new(0.0, 0.0),
            Vec2::new(20.0, 0.0),
            Vec2::new(20.0, 10.0),
            Vec2::new(10.0, 10.0),
            Vec2::new(10.0, 20.0),
            Vec2::new(0.0, 20.0),
        ])
        .unwrap();
        assert!(l.contains(Vec2::new(5.0, 15.0)));
        assert!(l.contains(Vec2::new(15.0, 5.0)));
        assert!(!l.contains(Vec2::new(15.0, 15.0)));
        assert!((l.area() - 300.0).abs() < 1e-9);
        assert!(
            !l.intersects_box(&Aabb::new(Vec2::new(12.0, 12.0), Vec2::new(30.0, 30.0)).unwrap())
        );
        assert!(l.intersects_box(&Aabb::new(Vec2::new(9.0, 12.0), Vec2::new(30.0, 30.0)).unwrap()));
    }

    #[test]
    fn aabb_ops() {
        let b = Aabb::new(Vec2::new(0.0, 0.0), Vec2::new(10.0, 10.0)).unwrap();
        assert!(b.contains_half_open(Vec2::new(0.0, 0.0)));
        assert!(!b.contains_half_open(Vec2::new(10.0, 5.0)));
        assert!(b.contains_closed(Vec2::new(10.0, 5.0)));
        assert_eq!(b.distance_squared(Vec2::new(13.0, 14.0)), 25.0);
        assert!(b.dilated(5.0).contains_closed(Vec2::new(14.0, 14.0)));
        assert!(Aabb::new(Vec2::new(1.0, 0.0), Vec2::new(0.0, 1.0)).is_err());
    }
}
