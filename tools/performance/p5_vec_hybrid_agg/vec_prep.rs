//! Deterministic 768d Clustered Embedding Generator + Exact Brute-Force Top-10 Ground Truth Oracle.
//! Generates N clustered Gaussian unit vectors (64 centroids) + Q independent perturbed query vectors
//! + exact cosine Top-10 ground truth across 5 filter selectivities (100%, 50%, 10%, 1%, 0.1%).
//! Zero external crates; compiles with `rustc --edition=2021 -O`.

use std::env;
use std::fs::File;
use std::io::{BufWriter, Write};

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_f32(&mut self) -> f32 {
        // Uniform in (0, 1)
        let u = ((self.next_u64() >> 40) as f32 + 0.5) / ((1u64 << 24) as f32);
        u
    }
    fn next_normal(&mut self) -> f32 {
        let u1 = self.next_f32().max(1e-7);
        let u2 = self.next_f32();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f32::consts::PI * u2).cos()
    }
}

fn normalize(v: &mut [f32]) {
    let norm: f32 = v.iter().map(|&x| x * x).sum::<f32>().sqrt().max(1e-12);
    for x in v.iter_mut() {
        *x /= norm;
    }
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    let mut s = 0.0f32;
    for i in 0..a.len() {
        s += a[i] * b[i];
    }
    s
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 5 {
        eprintln!("Usage: vec_prep OUT_DIR NUM_DOCS DIMS NUM_QUERIES");
        std::process::exit(1);
    }
    let out_dir = &args[1];
    let n_docs: usize = args[2].parse().unwrap();
    let dims: usize = args[3].parse().unwrap();
    let n_queries: usize = args[4].parse().unwrap();
    let clustered = args.get(5).map(|s| s == "clustered").unwrap_or(false);
    let noise_scale: f32 = if clustered { 1.0 / (dims as f32).sqrt() } else { 1.0 };
    std::fs::create_dir_all(out_dir).unwrap();

    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    let n_clusters = 64usize;

    // 1. Cluster centroids
    let mut centroids = vec![0.0f32; n_clusters * dims];
    for c in 0..n_clusters {
        let sl = &mut centroids[c * dims..(c + 1) * dims];
        for x in sl.iter_mut() {
            *x = rng.next_normal();
        }
        normalize(sl);
    }

    // 2. Document vectors (centroid + moderate noise -> realistic clustered manifold when `clustered`)
    let mut docs = vec![0.0f32; n_docs * dims];
    for d in 0..n_docs {
        let c = d % n_clusters;
        let cen = &centroids[c * dims..(c + 1) * dims];
        let dst = &mut docs[d * dims..(d + 1) * dims];
        for j in 0..dims {
            dst[j] = cen[j] + 0.55 * noise_scale * rng.next_normal();
        }
        normalize(dst);
    }

    // 3. Independent query vectors (perturbed centroids, NEVER equal to any indexed vector!)
    let mut queries = vec![0.0f32; n_queries * dims];
    for q in 0..n_queries {
        let c = (q * 7 + 3) % n_clusters;
        let cen = &centroids[c * dims..(c + 1) * dims];
        let dst = &mut queries[q * dims..(q + 1) * dims];
        for j in 0..dims {
            dst[j] = cen[j] + 0.60 * noise_scale * rng.next_normal();
        }
        normalize(dst);
    }

    // Write raw f32 binary files for fast loading
    {
        let mut wf = BufWriter::new(File::create(format!("{}/docs.f32", out_dir)).unwrap());
        for &v in &docs {
            wf.write_all(&v.to_le_bytes()).unwrap();
        }
    }
    {
        let mut wf = BufWriter::new(File::create(format!("{}/queries.f32", out_dir)).unwrap());
        for &v in &queries {
            wf.write_all(&v.to_le_bytes()).unwrap();
        }
    }

    // 4. Compute exact cosine Top-10 ground truth across 5 selectivities:
    //    sel_100: all docs
    //    sel_50:  d % 2 == 0  (50%)
    //    sel_10:  d % 10 == 0 (10%)
    //    sel_1:   d % 100 == 0 (1%)
    //    sel_01:  d % 1000 == 0 (0.1%)
    let sels: [(&str, usize); 5] = [
        ("sel_100", 1),
        ("sel_50", 2),
        ("sel_10", 10),
        ("sel_1", 100),
        ("sel_01", 1000),
    ];

    let mut of = BufWriter::new(File::create(format!("{}/oracle.json", out_dir)).unwrap());
    write!(of, "{{\"n_docs\":{},\"dims\":{},\"n_queries\":{},\"truth\":{{", n_docs, dims, n_queries).unwrap();
    for (si, &(sname, modulo)) in sels.iter().enumerate() {
        if si > 0 { write!(of, ",").unwrap(); }
        write!(of, "\"{}\":[", sname).unwrap();
        for q in 0..n_queries {
            let qv = &queries[q * dims..(q + 1) * dims];
            let mut scored: Vec<(f32, usize)> = Vec::with_capacity(n_docs / modulo + 1);
            let mut d = 0usize;
            while d < n_docs {
                let s = dot(qv, &docs[d * dims..(d + 1) * dims]);
                scored.push((s, d));
                d += modulo;
            }
            scored.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let k = scored.len().min(10);
            if q > 0 { write!(of, ",").unwrap(); }
            write!(of, "[").unwrap();
            for i in 0..k {
                if i > 0 { write!(of, ",").unwrap(); }
                write!(of, "{}", scored[i].1).unwrap();
            }
            write!(of, "]").unwrap();
        }
        write!(of, "]").unwrap();
    }
    writeln!(of, "}}}}").unwrap();
    eprintln!("Generated {}x{} docs, {} queries + exact top-10 oracle for 5 selectivities.", n_docs, dims, n_queries);
}
