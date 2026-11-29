// SPDX-License-Identifier: MIT OR Apache-2.0
//! Planar and 3-D geometry for the mock world (f64 internally; converted to [`vn_types::Vec3`] at the edges).
//!
//! Map geometry proper (Region polygons and Cell bounds for the server) belongs to `vn-spatial`; this module is
//! the mock world's own minimal copy so the mock and its validator do not wait on that crate (see the crate docs).
//! Only `+ - * /` and `sqrt` are used, so results are bit-identical across IEEE 754 platforms.

use std::ops::{Add, Sub};

use vn_types::Vec3;

/// A point or vector in the horizontal plane (metres; x = east, y = north).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct P2 {
    /// East (m).
    pub x: f64,
    /// North (m).
    pub y: f64,
}

impl P2 {
    /// A point from coordinates.
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Self { x, y }
    }
    /// Scaled vector.
    #[must_use]
    pub fn scale(self, k: f64) -> P2 {
        P2::new(self.x * k, self.y * k)
    }
    /// Dot product.
    #[must_use]
    pub fn dot(self, o: P2) -> f64 {
        self.x * o.x + self.y * o.y
    }
    /// 2-D cross product (z of the 3-D cross product).
    #[must_use]
    pub fn cross(self, o: P2) -> f64 {
        self.x * o.y - self.y * o.x
    }
    /// Squared length.
    #[must_use]
    pub fn len_sq(self) -> f64 {
        self.dot(self)
    }
    /// Length.
    #[must_use]
    pub fn len(self) -> f64 {
        self.len_sq().sqrt()
    }
    /// Distance to another point.
    #[must_use]
    pub fn dist(self, o: P2) -> f64 {
        self.sub(o).len()
    }
    /// The unit vector, or `None` for a (near-)zero vector.
    #[must_use]
    pub fn normalized(self) -> Option<P2> {
        let l = self.len();
        if l > 1e-12 && l.is_finite() {
            Some(self.scale(1.0 / l))
        } else {
            None
        }
    }
    /// True if both coordinates are finite.
    #[must_use]
    pub fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite()
    }
}

/// A 3-D point or vector (metres; z = up).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct V3 {
    /// East (m).
    pub x: f64,
    /// North (m).
    pub y: f64,
    /// Up (m).
    pub z: f64,
}

impl V3 {
    /// The zero vector.
    pub const ZERO: V3 = V3::new(0.0, 0.0, 0.0);

    /// A vector from components.
    #[must_use]
    pub const fn new(x: f64, y: f64, z: f64) -> Self {
        Self { x, y, z }
    }
    /// From a planar point and a height.
    #[must_use]
    pub const fn from_p2(p: P2, z: f64) -> Self {
        Self::new(p.x, p.y, z)
    }
    /// The horizontal part.
    #[must_use]
    pub const fn xy(self) -> P2 {
        P2::new(self.x, self.y)
    }
    /// Scaled vector.
    #[must_use]
    pub fn scale(self, k: f64) -> V3 {
        V3::new(self.x * k, self.y * k, self.z * k)
    }
    /// Dot product.
    #[must_use]
    pub fn dot(self, o: V3) -> f64 {
        self.x * o.x + self.y * o.y + self.z * o.z
    }
    /// Length.
    #[must_use]
    pub fn len(self) -> f64 {
        self.dot(self).sqrt()
    }
    /// The unit vector, or `None` for a (near-)zero vector.
    #[must_use]
    pub fn normalized(self) -> Option<V3> {
        let l = self.len();
        if l > 1e-12 && l.is_finite() {
            Some(self.scale(1.0 / l))
        } else {
            None
        }
    }
    /// Converts to the wire/bus type (f32). Values are finite by construction in the mock world.
    #[must_use]
    pub fn to_vec3(self) -> Vec3 {
        Vec3::new(self.x as f32, self.y as f32, self.z as f32)
    }
}

impl Add for P2 {
    type Output = P2;
    fn add(self, o: P2) -> P2 {
        P2::new(self.x + o.x, self.y + o.y)
    }
}
impl Sub for P2 {
    type Output = P2;
    fn sub(self, o: P2) -> P2 {
        P2::new(self.x - o.x, self.y - o.y)
    }
}
impl Add for V3 {
    type Output = V3;
    fn add(self, o: V3) -> V3 {
        V3::new(self.x + o.x, self.y + o.y, self.z + o.z)
    }
}
impl Sub for V3 {
    type Output = V3;
    fn sub(self, o: V3) -> V3 {
        V3::new(self.x - o.x, self.y - o.y, self.z - o.z)
    }
}

/// An axis-aligned box in the plane.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Aabb {
    /// Minimum corner.
    pub min: P2,
    /// Maximum corner.
    pub max: P2,
}

impl Aabb {
    /// The bounding box of points; `None` if there are none.
    #[must_use]
    pub fn of_points(points: &[P2]) -> Option<Aabb> {
        let first = *points.first()?;
        let mut b = Aabb {
            min: first,
            max: first,
        };
        for p in points {
            b.min.x = b.min.x.min(p.x);
            b.min.y = b.min.y.min(p.y);
            b.max.x = b.max.x.max(p.x);
            b.max.y = b.max.y.max(p.y);
        }
        Some(b)
    }
    /// True if `p` lies in the closed box grown by `margin`.
    #[must_use]
    pub fn contains(&self, p: P2, margin: f64) -> bool {
        p.x >= self.min.x - margin
            && p.x <= self.max.x + margin
            && p.y >= self.min.y - margin
            && p.y <= self.max.y + margin
    }
    /// Width times height.
    #[must_use]
    pub fn area(&self) -> f64 {
        (self.max.x - self.min.x) * (self.max.y - self.min.y)
    }
    /// The nearest point of the box to `p`.
    #[must_use]
    pub fn clamp(&self, p: P2) -> P2 {
        P2::new(
            p.x.clamp(self.min.x, self.max.x),
            p.y.clamp(self.min.y, self.max.y),
        )
    }
}

/// A line segment in the plane.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Segment {
    /// Start.
    pub a: P2,
    /// End.
    pub b: P2,
}

impl Segment {
    /// A segment between two points.
    #[must_use]
    pub const fn new(a: P2, b: P2) -> Self {
        Self { a, b }
    }
    /// Length.
    #[must_use]
    pub fn length(&self) -> f64 {
        self.a.dist(self.b)
    }
    /// Distance from `p` to the closest point of the segment.
    #[must_use]
    pub fn distance_to(&self, p: P2) -> f64 {
        let ab = self.b.sub(self.a);
        let l2 = ab.len_sq();
        if l2 <= 1e-18 {
            return p.dist(self.a);
        }
        let t = (p.sub(self.a).dot(ab) / l2).clamp(0.0, 1.0);
        p.dist(self.a.add(ab.scale(t)))
    }
    /// Distance from `p` to the infinite line through the segment.
    #[must_use]
    pub fn line_distance(&self, p: P2) -> f64 {
        let ab = self.b.sub(self.a);
        let l = ab.len();
        if l <= 1e-9 {
            return p.dist(self.a);
        }
        (ab.cross(p.sub(self.a)) / l).abs()
    }
    /// Projection parameter of `p` onto the segment's line, in metres from `a`.
    #[must_use]
    pub fn project_m(&self, p: P2) -> f64 {
        match self.b.sub(self.a).normalized() {
            Some(u) => p.sub(self.a).dot(u),
            None => 0.0,
        }
    }
    /// The intersection point of two segments if they cross or touch (non-parallel case only).
    #[must_use]
    pub fn intersection(&self, o: &Segment) -> Option<P2> {
        let r = self.b.sub(self.a);
        let s = o.b.sub(o.a);
        let denom = r.cross(s);
        if denom.abs() < 1e-12 {
            return None;
        }
        let qp = o.a.sub(self.a);
        let t = qp.cross(s) / denom;
        let u = qp.cross(r) / denom;
        let eps = 1e-9;
        if (-eps..=1.0 + eps).contains(&t) && (-eps..=1.0 + eps).contains(&u) {
            Some(self.a.add(r.scale(t)))
        } else {
            None
        }
    }
    /// The unsigned angle between the two segments' directions, folded into `[0°, 90°]`.
    #[must_use]
    pub fn crossing_angle_deg(&self, o: &Segment) -> Option<f64> {
        let u = self.b.sub(self.a).normalized()?;
        let v = o.b.sub(o.a).normalized()?;
        let cos = u.dot(v).abs().min(1.0);
        // acos is a libm call; this is used only by the validator, never by the deterministic simulation.
        Some(cos.acos().to_degrees())
    }
    /// The overlapping part of two collinear segments (within `eps` metres), if longer than `eps`.
    #[must_use]
    pub fn collinear_overlap(&self, o: &Segment, eps: f64) -> Option<Segment> {
        if self.line_distance(o.a) > eps || self.line_distance(o.b) > eps {
            return None;
        }
        let len = self.length();
        let (t0, t1) = {
            let p = self.project_m(o.a);
            let q = self.project_m(o.b);
            (p.min(q).max(0.0), p.max(q).min(len))
        };
        if t1 - t0 <= eps {
            return None;
        }
        let u = self.b.sub(self.a).normalized()?;
        Some(Segment::new(
            self.a.add(u.scale(t0)),
            self.a.add(u.scale(t1)),
        ))
    }
}

/// Why a polygon was rejected.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum GeomError {
    /// Fewer than three vertices.
    #[error("polygon needs at least 3 vertices, got {0}")]
    TooFewVertices(usize),
    /// A vertex was NaN or infinite.
    #[error("polygon vertex is not finite")]
    NonFinite,
    /// Zero (or near-zero) area.
    #[error("polygon has (near) zero area")]
    Degenerate,
    /// Two non-adjacent edges intersect.
    #[error("polygon is self-intersecting")]
    SelfIntersecting,
    /// More vertices than the loader accepts.
    #[error("polygon has {0} vertices, more than the limit {1}")]
    TooManyVertices(usize, usize),
}

/// Maximum vertices per polygon accepted by the loader (bounded work per query) [INVENTED].
pub const MAX_POLYGON_VERTICES: usize = 4096;

/// A simple (non-self-intersecting) polygon without holes.
#[derive(Debug, Clone, PartialEq)]
pub struct Polygon {
    points: Vec<P2>,
    bbox: Aabb,
    area: f64,
}

impl Polygon {
    /// Validates and builds a polygon. The closing edge is implicit (do not repeat the first vertex).
    pub fn new(mut points: Vec<P2>) -> Result<Self, GeomError> {
        if points.len() > MAX_POLYGON_VERTICES {
            return Err(GeomError::TooManyVertices(
                points.len(),
                MAX_POLYGON_VERTICES,
            ));
        }
        if points.iter().any(|p| !p.is_finite()) {
            return Err(GeomError::NonFinite);
        }
        // Tolerate an explicitly repeated closing vertex.
        if points.len() > 3 && points.first() == points.last() {
            points.pop();
        }
        if points.len() < 3 {
            return Err(GeomError::TooFewVertices(points.len()));
        }
        let bbox = Aabb::of_points(&points).ok_or(GeomError::TooFewVertices(0))?;
        let signed = signed_area(&points);
        if signed.abs() < 1e-6 {
            return Err(GeomError::Degenerate);
        }
        let poly = Self {
            points,
            bbox,
            area: signed.abs(),
        };
        if poly.self_intersects() {
            return Err(GeomError::SelfIntersecting);
        }
        Ok(poly)
    }

    /// An axis-aligned rectangle.
    pub fn rect(min: P2, max: P2) -> Result<Self, GeomError> {
        Self::new(vec![min, P2::new(max.x, min.y), max, P2::new(min.x, max.y)])
    }

    /// The vertices (closing edge implicit).
    #[must_use]
    pub fn points(&self) -> &[P2] {
        &self.points
    }

    /// The bounding box.
    #[must_use]
    pub fn bbox(&self) -> Aabb {
        self.bbox
    }

    /// The (unsigned) area in m².
    #[must_use]
    pub fn area(&self) -> f64 {
        self.area
    }

    /// The edges, including the closing edge.
    pub fn edges(&self) -> impl Iterator<Item = Segment> + '_ {
        let firsts = self.points.iter().copied();
        let seconds = self
            .points
            .iter()
            .copied()
            .skip(1)
            .chain(self.points.first().copied());
        firsts.zip(seconds).map(|(a, b)| Segment::new(a, b))
    }

    /// Half-open point-in-polygon test (crossing number). In a tiling, a point on a shared edge belongs to exactly
    /// one of the polygons for all but measure-zero cases, which is what Region lookup needs.
    #[must_use]
    pub fn contains(&self, p: P2) -> bool {
        if !self.bbox.contains(p, 0.0) {
            return false;
        }
        let mut inside = false;
        for e in self.edges() {
            let (pi, pj) = (e.a, e.b);
            if (pi.y > p.y) != (pj.y > p.y) {
                let x_int = (pj.x - pi.x) * (p.y - pi.y) / (pj.y - pi.y) + pi.x;
                if p.x < x_int {
                    inside = !inside;
                }
            }
        }
        inside
    }

    /// True if `p` is inside or within `eps` metres of the boundary.
    #[must_use]
    pub fn contains_closed(&self, p: P2, eps: f64) -> bool {
        if !self.bbox.contains(p, eps) {
            return false;
        }
        self.contains(p) || self.boundary_distance(p) <= eps
    }

    /// Distance from `p` to the polygon's boundary.
    #[must_use]
    pub fn boundary_distance(&self, p: P2) -> f64 {
        self.edges()
            .map(|e| e.distance_to(p))
            .fold(f64::INFINITY, f64::min)
    }

    /// Distance from `p` to the polygon (0 inside).
    #[must_use]
    pub fn distance_to(&self, p: P2) -> f64 {
        if self.contains(p) {
            0.0
        } else {
            self.boundary_distance(p)
        }
    }

    fn self_intersects(&self) -> bool {
        let edges: Vec<Segment> = self.edges().collect();
        let n = edges.len();
        for (i, e1) in edges.iter().enumerate() {
            for (j, e2) in edges.iter().enumerate().skip(i + 2) {
                // The first and last edges are adjacent through the closing vertex.
                if i == 0 && j + 1 == n {
                    continue;
                }
                if e1.intersection(e2).is_some() {
                    return true;
                }
            }
        }
        false
    }
}

fn signed_area(points: &[P2]) -> f64 {
    let firsts = points.iter().copied();
    let seconds = points
        .iter()
        .copied()
        .skip(1)
        .chain(points.first().copied());
    firsts.zip(seconds).map(|(a, b)| a.cross(b)).sum::<f64>() / 2.0
}

/// Merges `[start, end]` intervals and returns their total covered length inside `[0, limit]`.
#[must_use]
pub fn covered_length(mut intervals: Vec<(f64, f64)>, limit: f64) -> f64 {
    intervals.retain(|(a, b)| a.is_finite() && b.is_finite());
    for iv in &mut intervals {
        let (a, b) = *iv;
        *iv = (a.min(b).max(0.0), a.max(b).min(limit));
    }
    intervals.retain(|(a, b)| b > a);
    intervals.sort_by(|x, y| x.0.total_cmp(&y.0));
    let mut total = 0.0;
    let mut cur: Option<(f64, f64)> = None;
    for (a, b) in intervals {
        cur = match cur {
            None => Some((a, b)),
            Some((ca, cb)) if a <= cb => Some((ca, cb.max(b))),
            Some((ca, cb)) => {
                total += cb - ca;
                Some((a, b))
            }
        };
    }
    if let Some((ca, cb)) = cur {
        total += cb - ca;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sq() -> Polygon {
        Polygon::rect(P2::new(0.0, 0.0), P2::new(10.0, 10.0)).unwrap()
    }

    #[test]
    fn polygon_basics() {
        let p = sq();
        assert_eq!(p.area(), 100.0);
        assert_eq!(p.edges().count(), 4);
        assert!(p.contains(P2::new(5.0, 5.0)));
        assert!(!p.contains(P2::new(15.0, 5.0)));
        assert!(p.contains_closed(P2::new(10.0, 5.0), 0.01));
        assert_eq!(p.distance_to(P2::new(13.0, 14.0)), 5.0);
        assert_eq!(p.distance_to(P2::new(3.0, 3.0)), 0.0);
    }

    #[test]
    fn rejects_bad_polygons() {
        assert_eq!(
            Polygon::new(vec![P2::new(0.0, 0.0), P2::new(1.0, 0.0)]),
            Err(GeomError::TooFewVertices(2))
        );
        assert_eq!(
            Polygon::new(vec![
                P2::new(0.0, 0.0),
                P2::new(1.0, 0.0),
                P2::new(2.0, 0.0)
            ]),
            Err(GeomError::Degenerate)
        );
        assert_eq!(
            Polygon::new(vec![
                P2::new(0.0, 0.0),
                P2::new(f64::NAN, 0.0),
                P2::new(2.0, 1.0)
            ]),
            Err(GeomError::NonFinite)
        );
        // An asymmetric bow tie (non-zero net area, so the self-intersection check is what rejects it).
        assert_eq!(
            Polygon::new(vec![
                P2::new(0.0, 0.0),
                P2::new(10.0, 10.0),
                P2::new(10.0, 0.0),
                P2::new(0.0, 4.0)
            ]),
            Err(GeomError::SelfIntersecting)
        );
    }

    #[test]
    fn shared_edge_belongs_to_one_side() {
        let a = Polygon::rect(P2::new(0.0, 0.0), P2::new(10.0, 10.0)).unwrap();
        let b = Polygon::rect(P2::new(10.0, 0.0), P2::new(20.0, 10.0)).unwrap();
        for y in [0.5, 3.0, 9.5] {
            let p = P2::new(10.0, y);
            assert_eq!(u8::from(a.contains(p)) + u8::from(b.contains(p)), 1);
        }
    }

    #[test]
    fn segments() {
        let s = Segment::new(P2::new(0.0, 0.0), P2::new(10.0, 0.0));
        let t = Segment::new(P2::new(5.0, -5.0), P2::new(5.0, 5.0));
        assert_eq!(s.intersection(&t), Some(P2::new(5.0, 0.0)));
        assert_eq!(s.crossing_angle_deg(&t).map(f64::round), Some(90.0));
        assert_eq!(s.distance_to(P2::new(15.0, 0.0)), 5.0);
        let o = Segment::new(P2::new(8.0, 0.0), P2::new(30.0, 0.0));
        let ov = s.collinear_overlap(&o, 0.01).unwrap();
        assert_eq!(ov.length(), 2.0);
        assert!(s.collinear_overlap(&t, 0.01).is_none());
    }

    #[test]
    fn covered_length_merges() {
        assert_eq!(
            covered_length(vec![(0.0, 2.0), (1.0, 3.0), (5.0, 6.0)], 10.0),
            4.0
        );
        assert_eq!(covered_length(vec![(-5.0, 20.0)], 10.0), 10.0);
        assert_eq!(covered_length(vec![], 10.0), 0.0);
    }
}
