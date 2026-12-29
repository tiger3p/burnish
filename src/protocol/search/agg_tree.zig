//! Distributed Aggregation Tree (`AggTreePlan` / `AggTreeResults`) wire contract (`DESIGN-QUERY-DSL §2.5 & §3.1`).
//!
//! Exposes 100% of Wimble Core's aggregation engine (12 aggregation kinds, arbitrary
//! nested sub-aggs, calendar + IANA timezone date_histogram, exact & t-digest percentiles,
//! exact & HLL cardinality, multi_terms, composite cursor pagination, facet paths, ranges,
//! filters, top_hits, bounded bytecode scripted_metric, and all 7 post-reduction pipelines).
//! Pure protocol types with zero Core, storage, or server dependencies.
const std = @import("std");
const A = std.mem.Allocator;
const query_mod = @import("query.zig");
const filters_mod = @import("filters.zig");
const values_mod = @import("values.zig");
const inspect_mod = @import("inspect.zig");

pub const max_depth: usize = 16;
pub const max_nodes: usize = 256;
pub const max_buckets_wire: usize = 100_000;
pub const max_percents: usize = 1024;
pub const max_sources: usize = 16;
pub const max_filters: usize = 1024;
pub const max_ranges: usize = 1024;
pub const max_pipelines: usize = 64;
pub const max_top_hits_window: u32 = 10_000;
pub const max_top_hits_sorts: usize = 64;
pub const max_top_hits_fields: usize = 64;
pub const max_script_code: usize = 4096;
pub const max_script_state: usize = 16;
pub const max_script_inputs: usize = 64;
pub const max_hll_precision: u8 = 14;
pub const min_hll_precision: u8 = 4;

pub const FieldSource = struct {
    field: []const u8,
    json: ?values_mod.JsonProjection = null,
    spatial: ?values_mod.SpatialProjection = null,
};

pub const ScriptInstruction = union(enum(u8)) {
    constant: f64 = 1,
    input: u8 = 2,
    missing = 3,
    add = 4,
    sub = 5,
    mul = 6,
    div = 7,
    min = 8,
    max = 9,
    coalesce = 10,
    negate = 11,
    abs = 12,
    ln = 13,
    log10 = 14,
    log1p = 15,
    exp = 16,
    sqrt = 17,
};

pub const ScriptProgram = struct {
    code: []const ScriptInstruction,
};

pub const ScriptField = struct {
    source: FieldSource,
    selector: values_mod.Selector = .min,
};

pub const ScriptDocument = struct {
    inputs: []const ScriptField,
    program: ScriptProgram,
};

pub const ScriptedMetricSpec = struct {
    inputs: []const ScriptField = &.{},
    initial: []const ?f64,
    map: []const ScriptProgram,
    reduce: []const ScriptProgram,
    finalize: ScriptProgram,
};

pub const CalendarUnit = enum(u8) { day = 1, week = 2, month = 3, quarter = 4, year = 5 };

pub const HistogramInterval = union(enum(u8)) {
    integer: struct { width: u64, offset: i64 = 0 } = 1,
    float: struct { width: f64, offset: f64 = 0 } = 2,
    calendar: struct {
        unit: CalendarUnit,
        time_zone: ?[]const u8 = null,
        offset_minutes: i16 = 0,
    } = 3,
};

pub const RangeBound = union(enum(u8)) {
    unsigned: u64 = 1,
    signed: i64 = 2,
    float: f64 = 3,
    text: []const u8 = 4,
};

pub const RangeBounds = struct {
    min: RangeBound,
    max: RangeBound,
};

pub const RangeSpec = struct {
    key: ?[]const u8 = null,
    from: ?RangeBound = null,
    to: ?RangeBound = null,
};

pub const MetricOrderKind = enum(u8) {
    count = 1,
    sum = 2,
    min = 3,
    max = 4,
    average = 5,
    variance_population = 6,
    variance_sample = 7,
    stddev_population = 8,
    stddev_sample = 9,
    percentile = 10,
    cardinality = 11,
    script_value = 12,
};

pub const MetricOrder = struct {
    child: []const u8,
    metric: MetricOrderKind,
    percent: ?f64 = null,
    desc: bool = true,
};

pub const TermsOrder = enum(u8) { count_desc = 1, key_asc = 2 };

pub const TermsSpec = struct {
    source: FieldSource,
    size: u32 = 10,
    order: TermsOrder = .count_desc,
    metric_order: ?MetricOrder = null,
    /// Explicit opt-in per-shard truncation budget (`null` = 100% exact default).
    shard_size: ?u32 = null,
};

pub const FacetEncoding = enum(u8) { raw = 1, escaped = 2 };

pub const FacetSpec = struct {
    source: FieldSource,
    root: []const u8 = "/",
    depth: u32 = 1,
    encoding: FacetEncoding = .raw,
    size: u32 = 10,
    order: TermsOrder = .count_desc,
    metric_order: ?MetricOrder = null,
};

pub const TupleSource = struct {
    name: []const u8 = "",
    source: FieldSource,
    desc: bool = false,
    missing_bucket: bool = false,
    missing_first: bool = true,
    histogram: ?HistogramInterval = null,
};

pub const MultiTermsOrder = enum(u8) { key = 1, count_desc = 2 };

pub const MultiTermsSpec = struct {
    sources: []const TupleSource,
    size: u32 = 10,
    order: MultiTermsOrder = .count_desc,
};

pub const CompositeSpec = struct {
    sources: []const TupleSource,
    size: u32 = 10,
    after_key_hex: ?[]const u8 = null,
};

pub const FilterSpec = struct {
    name: []const u8,
    query: query_mod.Query,
};

pub const HistogramSpec = struct {
    source: FieldSource,
    interval: HistogramInterval,
    min_doc_count: u64 = 1,
    hard_bounds: ?RangeBounds = null,
    extended_bounds: ?RangeBounds = null,
    max_buckets: u32 = 100_000,
    is_date: bool = false,
};

pub const StatsSpec = struct {
    source: ?FieldSource = null,
    extended: bool = false,
    script: ?ScriptDocument = null,
};

pub const CardinalityMode = enum(u8) { exact = 1, hll = 2 };

pub const CardinalitySpec = struct {
    source: FieldSource,
    mode: CardinalityMode = .hll,
    precision: u8 = 12,
    missing_bucket: bool = false,
    max_values: u32 = 1_000_000,
};

pub const PercentilesMode = enum(u8) { exact = 1, tdigest = 2 };

pub const PercentilesSpec = struct {
    source: FieldSource,
    percents: []const f64 = &.{ 1, 5, 25, 50, 75, 95, 99 },
    mode: PercentilesMode = .tdigest,
    compression: u16 = 100,
    max_values: u32 = 1_000_000,
};

pub const TopHitsSortKind = enum(u8) { score = 1, auto = 2, numeric = 3, string = 4 };

pub const TopHitsSort = struct {
    kind: TopHitsSortKind = .score,
    source: ?FieldSource = null,
    desc: bool = true,
    missing_first: bool = false,
    selector: values_mod.Selector = .min,
};

pub const TopHitsSpec = struct {
    size: u32 = 3,
    offset: u32 = 0,
    sorts: []const TopHitsSort = &.{},
    fields: []const FieldSource = &.{},
    source: ?inspect_mod.SourceFilter = null,
};

pub const PipelineOp = enum(u8) {
    sum_bucket = 1,
    avg_bucket = 2,
    min_bucket = 3,
    max_bucket = 4,
    cumulative_sum = 5,
    derivative = 6,
    moving_average = 7,
};

pub const PipelineMetric = enum(u8) {
    count = 1,
    sum = 2,
    min = 3,
    max = 4,
    average = 5,
    cardinality = 6,
    script_value = 7,
};

pub const PipelineStepBucket = union(enum(u8)) {
    key: []const u8 = 1,
    index: u32 = 2,
};

pub const PipelineStep = struct {
    aggregation: []const u8,
    bucket: PipelineStepBucket,
};

pub const PipelineSource = union(enum(u8)) {
    doc_count = 1,
    value_count = 2,
    metric: struct {
        child: []const u8,
        metric: PipelineMetric,
        path: []const PipelineStep = &.{},
    } = 3,
    pipeline: []const u8 = 4,
};

pub const PipelineGap = enum(u8) { skip = 1, insert_zero = 2 };

pub const PipelineSpec = struct {
    name: []const u8,
    operation: PipelineOp,
    source: PipelineSource,
    gap: PipelineGap = .skip,
    window: u32 = 3,
    script: ?ScriptProgram = null,
};

pub const NestedSpec = struct {
    field: []const u8,
    path: []const []const u8 = &.{},
    where: ?filters_mod.JsonNested = null,
};

pub const RequestKind = union(enum(u8)) {
    stats: StatsSpec = 1,
    scripted_metric: ScriptedMetricSpec = 2,
    cardinality: CardinalitySpec = 3,
    percentiles: PercentilesSpec = 4,
    top_hits: TopHitsSpec = 5,
    terms: TermsSpec = 6,
    facet: FacetSpec = 7,
    multi_terms: MultiTermsSpec = 8,
    composite: CompositeSpec = 9,
    ranges: struct { source: FieldSource, ranges: []const RangeSpec } = 10,
    filters: []const FilterSpec = 11,
    histogram: HistogramSpec = 12,
    nested: NestedSpec = 13,
};

pub const Request = struct {
    name: []const u8,
    kind: RequestKind,
    children: []const Request = &.{},
    pipelines: []const PipelineSpec = &.{},
};

// ---------------------------------------------------------------------------
// Result DTOs (Wire-safe, zero Core/Reader pointers)
// ---------------------------------------------------------------------------

pub const StatsResult = struct {
    count: u64,
    min: ?values_mod.Scalar = null,
    max: ?values_mod.Scalar = null,
    sum: values_mod.Sum = .{ .unsigned = 0 },
    average: ?f64 = null,
    variance_population: ?f64 = null,
    variance_sample: ?f64 = null,
    stddev_population: ?f64 = null,
    stddev_sample: ?f64 = null,
};

pub const ScriptedMetricResult = struct {
    value: ?f64 = null,
    state: []const ?f64 = &.{},
};

pub const CardinalityResult = struct {
    value: u64,
    approximate: bool = false,
};

pub const PercentileValue = struct {
    percent: f64,
    value: ?f64 = null,
};

pub const PercentilesResult = struct {
    value_count: u64,
    approximate: bool = false,
    values: []const PercentileValue = &.{},
};

pub const TopHitField = struct {
    name: []const u8,
    values: []const values_mod.Scalar = &.{},
};

pub const TopHit = struct {
    kind: []const u8,
    key: []const u8,
    score: ?f32 = null,
    sort: []const ?values_mod.Scalar = &.{},
    fields: []const TopHitField = &.{},
    source_json: ?[]const u8 = null,
};

pub const TupleKeyItem = struct {
    name: []const u8,
    value: ?values_mod.Scalar = null,
};

pub const BucketKey = union(enum(u8)) {
    filter: []const u8 = 1,
    term: []const u8 = 2,
    tuple: []const TupleKeyItem = 3,
    range: struct {
        index: u32,
        key: ?[]const u8 = null,
        from: ?values_mod.Scalar = null,
        to: ?values_mod.Scalar = null,
    } = 4,
    histogram_int: i128 = 5,
    histogram_float: f64 = 6,
    histogram_date: i64 = 7,
};

pub const BucketResult = struct {
    key: BucketKey,
    doc_count: u64,
    value_count: u64,
    children: []const ResultNode = &.{},
};

pub const PipelineResult = struct {
    name: []const u8,
    value: ?f64 = null,
    values: []const ?f64 = &.{},
};

pub const NestedResult = struct {
    doc_count: u64,
    children: []const ResultNode = &.{},
};

pub const ResultPayload = union(enum(u8)) {
    stats: StatsResult = 1,
    scripted_metric: ScriptedMetricResult = 2,
    cardinality: CardinalityResult = 3,
    percentiles: PercentilesResult = 4,
    top_hits: []const TopHit = 5,
    buckets: []const BucketResult = 6,
    nested: NestedResult = 7,
};

pub const ResultNode = struct {
    name: []const u8,
    matched_docs: u64,
    missing_docs: u64,
    other_docs: u64 = 0,
    other_docs_exact: bool = true,
    doc_count_error_upper_bound: u64 = 0,
    after_key_hex: ?[]const u8 = null,
    payload: ResultPayload,
    pipelines: []const PipelineResult = &.{},
};

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn validateIdent(s: []const u8, err: anyerror) !void {
    if (s.len == 0 or s.len > 256 or !std.unicode.utf8ValidateSlice(s)) return err;
}

fn validateFieldSource(src: FieldSource) !void {
    try validateIdent(src.field, error.InvalidSearchRequest);
    if (src.json != null and src.spatial != null) return error.InvalidSearchRequest;
    if (src.json) |jp| if (!jp.isValid()) return error.InvalidSearchRequest;
    if (src.spatial) |sp| if (!sp.isValid()) return error.InvalidSearchRequest;
}

fn validateScriptProgram(prog: ScriptProgram, max_inputs: usize) !void {
    if (prog.code.len == 0 or prog.code.len > max_script_code) return error.InvalidSearchRequest;
    var depth: usize = 0;
    for (prog.code) |op| {
        switch (op) {
            .constant => |x| {
                if (!std.math.isFinite(x)) return error.InvalidSearchRequest;
                depth += 1;
            },
            .input => |i| {
                if (i >= max_inputs) return error.InvalidSearchRequest;
                depth += 1;
            },
            .missing => depth += 1,
            .negate, .abs, .ln, .log10, .log1p, .exp, .sqrt => if (depth == 0) return error.InvalidSearchRequest,
            else => {
                if (depth < 2) return error.InvalidSearchRequest;
                depth -= 1;
            },
        }
        if (depth > 64) return error.InvalidSearchRequest;
    }
    if (depth != 1) return error.InvalidSearchRequest;
}

fn validateInterval(iv: HistogramInterval) !void {
    switch (iv) {
        .integer => |v| if (v.width == 0) return error.InvalidSearchRequest,
        .float => |v| if (!std.math.isFinite(v.width) or v.width <= 0 or !std.math.isFinite(v.offset)) return error.InvalidSearchRequest,
        .calendar => |v| {
            if (v.time_zone) |tz| {
                if (tz.len == 0 or tz.len > 255 or !std.unicode.utf8ValidateSlice(tz)) return error.InvalidSearchRequest;
                if (v.offset_minutes != 0) return error.InvalidSearchRequest;
            }
            if (v.offset_minutes < -1439 or v.offset_minutes > 1439) return error.InvalidSearchRequest;
        },
    }
}

fn validateRangeBound(b: RangeBound) !void {
    switch (b) {
        .float => |f| if (!std.math.isFinite(f)) return error.InvalidSearchRequest,
        .text => |s| if (s.len == 0 or s.len > 256 or !std.unicode.utf8ValidateSlice(s)) return error.InvalidSearchRequest,
        .unsigned, .signed => {},
    }
}

pub fn validateRequests(reqs: []const Request) !void {
    var total: usize = 0;
    try validateRequestsDepth(reqs, 0, &total);
}

fn validateRequestsDepth(reqs: []const Request, depth: usize, total: *usize) !void {
    if (depth >= max_depth and reqs.len != 0) return error.InvalidSearchRequest;
    for (reqs, 0..) |req, i| {
        total.* += 1;
        if (total.* > max_nodes) return error.InvalidSearchRequest;
        try validateIdent(req.name, error.InvalidSearchRequest);
        for (reqs[0..i]) |prev| {
            if (std.mem.eql(u8, prev.name, req.name)) return error.InvalidSearchRequest;
        }
        switch (req.kind) {
            .stats => |st| {
                if (req.children.len != 0 or req.pipelines.len != 0) return error.InvalidSearchRequest;
                if (st.script) |sc| {
                    if (st.source != null) return error.InvalidSearchRequest;
                    if (sc.inputs.len > max_script_inputs) return error.InvalidSearchRequest;
                    for (sc.inputs) |inp| try validateFieldSource(inp.source);
                    try validateScriptProgram(sc.program, sc.inputs.len);
                } else {
                    const src = st.source orelse return error.InvalidSearchRequest;
                    try validateFieldSource(src);
                }
            },
            .scripted_metric => |sm| {
                if (req.children.len != 0 or req.pipelines.len != 0) return error.InvalidSearchRequest;
                const n = sm.initial.len;
                if (n == 0 or n > max_script_state or sm.inputs.len > max_script_inputs - n) return error.InvalidSearchRequest;
                if (sm.map.len != n or sm.reduce.len != n) return error.InvalidSearchRequest;
                for (sm.initial) |v| if (v) |x| if (!std.math.isFinite(x)) return error.InvalidSearchRequest;
                for (sm.inputs) |inp| try validateFieldSource(inp.source);
                for (sm.map) |prog| try validateScriptProgram(prog, n + sm.inputs.len);
                for (sm.reduce) |prog| try validateScriptProgram(prog, n * 2);
                try validateScriptProgram(sm.finalize, n);
            },
            .cardinality => |c| {
                if (req.children.len != 0 or req.pipelines.len != 0) return error.InvalidSearchRequest;
                try validateFieldSource(c.source);
                if (c.max_values == 0 or c.precision < min_hll_precision or c.precision > max_hll_precision) return error.InvalidSearchRequest;
            },
            .percentiles => |p| {
                if (req.children.len != 0 or req.pipelines.len != 0) return error.InvalidSearchRequest;
                try validateFieldSource(p.source);
                if (p.max_values == 0 or p.percents.len == 0 or p.percents.len > max_percents) return error.InvalidSearchRequest;
                if (p.mode == .tdigest and (p.compression < 10 or p.compression > 10_000)) return error.InvalidSearchRequest;
                for (p.percents, 0..) |pct, pi| {
                    if (!std.math.isFinite(pct) or pct < 0 or pct > 100) return error.InvalidSearchRequest;
                    for (p.percents[0..pi]) |prev| if (prev == pct) return error.InvalidSearchRequest;
                }
            },
            .top_hits => |th| {
                if (req.children.len != 0 or req.pipelines.len != 0) return error.InvalidSearchRequest;
                const cap = std.math.add(u32, th.offset, th.size) catch return error.InvalidSearchRequest;
                if (cap > max_top_hits_window) return error.InvalidSearchRequest;
                if (th.sorts.len > max_top_hits_sorts or th.fields.len > max_top_hits_fields) return error.InvalidSearchRequest;
                for (th.sorts) |s| {
                    if (s.kind == .score) {
                        if (s.source != null) return error.InvalidSearchRequest;
                    } else {
                        const src = s.source orelse return error.InvalidSearchRequest;
                        try validateFieldSource(src);
                    }
                }
                for (th.fields) |f| try validateFieldSource(f);
                if (th.source) |sf| try sf.validate();
            },
            .terms => |t| {
                try validateFieldSource(t.source);
                if (t.metric_order) |mo| try validateMetricOrder(mo);
                if (t.shard_size) |ss| {
                    if (ss == 0 or ss > max_buckets_wire) return error.InvalidSearchRequest;
                }
            },
            .facet => |f| {
                try validateFieldSource(f.source);
                if (f.root.len == 0 or f.root[0] != '/' or !std.unicode.utf8ValidateSlice(f.root)) return error.InvalidSearchRequest;
                if (f.depth == 0 or f.depth > 64) return error.InvalidSearchRequest;
                if (f.metric_order) |mo| try validateMetricOrder(mo);
            },
            .multi_terms => |mt| {
                if (mt.sources.len == 0 or mt.sources.len > max_sources or mt.size == 0) return error.InvalidSearchRequest;
                for (mt.sources) |src| {
                    if (src.name.len != 0) try validateIdent(src.name, error.InvalidSearchRequest);
                    try validateFieldSource(src.source);
                    if (src.histogram) |iv| try validateInterval(iv);
                }
            },
            .composite => |cp| {
                if (cp.sources.len == 0 or cp.sources.len > max_sources or cp.size == 0) return error.InvalidSearchRequest;
                if (cp.after_key_hex) |hex| {
                    if (hex.len == 0 or hex.len > 131_072 or hex.len % 2 != 0) return error.InvalidSearchRequest;
                    for (hex) |ch| {
                        if (!std.ascii.isHex(ch)) return error.InvalidSearchRequest;
                    }
                }
                for (cp.sources) |src| {
                    if (src.name.len != 0) try validateIdent(src.name, error.InvalidSearchRequest);
                    try validateFieldSource(src.source);
                    if (src.histogram) |iv| try validateInterval(iv);
                }
            },
            .ranges => |rg| {
                try validateFieldSource(rg.source);
                if (rg.ranges.len == 0 or rg.ranges.len > max_ranges) return error.InvalidSearchRequest;
                for (rg.ranges) |r| {
                    if (r.key) |k| try validateIdent(k, error.InvalidSearchRequest);
                    if (r.from) |b| try validateRangeBound(b);
                    if (r.to) |b| try validateRangeBound(b);
                }
            },
            .filters => |fs| {
                if (fs.len == 0 or fs.len > max_filters) return error.InvalidSearchRequest;
                for (fs, 0..) |f, fi| {
                    try validateIdent(f.name, error.InvalidSearchRequest);
                    for (fs[0..fi]) |prev| if (std.mem.eql(u8, prev.name, f.name)) return error.InvalidSearchRequest;
                    try query_mod.validateQuery(f.query);
                    try query_mod.rejectExternalNodes(f.query, false);
                    if (f.query == .term and f.query.term.value.len == 0) return error.InvalidSearchRequest;
                }
            },
            .histogram => |h| {
                try validateFieldSource(h.source);
                try validateInterval(h.interval);
                if (h.max_buckets == 0 or h.max_buckets > max_buckets_wire) return error.InvalidSearchRequest;
                if (h.hard_bounds) |hb| {
                    try validateRangeBound(hb.min);
                    try validateRangeBound(hb.max);
                }
                if (h.extended_bounds) |eb| {
                    if (h.min_doc_count != 0) return error.InvalidSearchRequest;
                    try validateRangeBound(eb.min);
                    try validateRangeBound(eb.max);
                }
            },
            .nested => |n| {
                if (req.pipelines.len != 0) return error.InvalidSearchRequest;
                try validateIdent(n.field, error.InvalidSearchRequest);
                if (n.path.len > 64) return error.InvalidSearchRequest;
                for (n.path) |seg| try validateIdent(seg, error.InvalidSearchRequest);
                if (n.where) |w| {
                    try filters_mod.validateNested(w);
                    if (!std.mem.eql(u8, w.field, n.field)) return error.InvalidSearchRequest;
                    if (w.path.len != n.path.len) return error.InvalidSearchRequest;
                    for (w.path, n.path) |a_seg, b_seg| {
                        if (!std.mem.eql(u8, a_seg, b_seg)) return error.InvalidSearchRequest;
                    }
                }
            },
        }
        if (req.children.len != 0) try validateRequestsDepth(req.children, depth + 1, total);
        if (req.pipelines.len > max_pipelines) return error.InvalidSearchRequest;
        for (req.pipelines, 0..) |pipe, pi| {
            try validateIdent(pipe.name, error.InvalidSearchRequest);
            for (req.pipelines[0..pi]) |prev| if (std.mem.eql(u8, prev.name, pipe.name)) return error.InvalidSearchRequest;
            for (req.children) |ch| if (std.mem.eql(u8, ch.name, pipe.name)) return error.InvalidSearchRequest;
            if (pipe.operation == .moving_average and (pipe.window == 0 or pipe.window > 65536)) return error.InvalidSearchRequest;
            if (pipe.script) |sc| try validateScriptProgram(sc, 1);
            switch (pipe.source) {
                .doc_count, .value_count => {},
                .pipeline => |pname| try validateIdent(pname, error.InvalidSearchRequest),
                .metric => |m| {
                    try validateIdent(m.child, error.InvalidSearchRequest);
                    if (m.path.len > max_depth) return error.InvalidSearchRequest;
                    for (m.path) |step| {
                        try validateIdent(step.aggregation, error.InvalidSearchRequest);
                        if (step.bucket == .key) try validateIdent(step.bucket.key, error.InvalidSearchRequest);
                    }
                },
            }
        }
    }
}

fn validateMetricOrder(mo: MetricOrder) !void {
    try validateIdent(mo.child, error.InvalidSearchRequest);
    if ((mo.metric == .percentile) != (mo.percent != null)) return error.InvalidSearchRequest;
    if (mo.percent) |p| if (!std.math.isFinite(p) or p < 0 or p > 100) return error.InvalidSearchRequest;
}

pub fn validateResults(results: []const ResultNode) !void {
    var total_nodes: usize = 0;
    try validateResultsDepth(results, 0, &total_nodes);
}

fn validateResultsDepth(results: []const ResultNode, depth: usize, total_nodes: *usize) !void {
    if (depth >= max_depth and results.len != 0) return error.InvalidSearchResult;
    for (results, 0..) |res, i| {
        total_nodes.* += 1;
        if (total_nodes.* > max_buckets_wire * 4) return error.InvalidSearchResult;
        try validateIdent(res.name, error.InvalidSearchResult);
        for (results[0..i]) |prev| if (std.mem.eql(u8, prev.name, res.name)) return error.InvalidSearchResult;
        if (res.after_key_hex) |hex| {
            if (hex.len == 0 or hex.len > 131_072 or hex.len % 2 != 0) return error.InvalidSearchResult;
        }
        switch (res.payload) {
            .stats => |st| {
                if (st.average) |v| if (!std.math.isFinite(v)) return error.InvalidSearchResult;
                if (st.variance_population) |v| if (!std.math.isFinite(v)) return error.InvalidSearchResult;
                if (st.variance_sample) |v| if (!std.math.isFinite(v)) return error.InvalidSearchResult;
                if (st.stddev_population) |v| if (!std.math.isFinite(v)) return error.InvalidSearchResult;
                if (st.stddev_sample) |v| if (!std.math.isFinite(v)) return error.InvalidSearchResult;
            },
            .scripted_metric => |sm| {
                if (sm.value) |v| if (!std.math.isFinite(v)) return error.InvalidSearchResult;
                if (sm.state.len > max_script_state) return error.InvalidSearchResult;
                for (sm.state) |sv| if (sv) |x| if (!std.math.isFinite(x)) return error.InvalidSearchResult;
            },
            .cardinality => {},
            .percentiles => |p| {
                if (p.values.len > max_percents) return error.InvalidSearchResult;
                for (p.values) |pv| {
                    if (!std.math.isFinite(pv.percent)) return error.InvalidSearchResult;
                    if (pv.value) |v| if (!std.math.isFinite(v)) return error.InvalidSearchResult;
                }
            },
            .top_hits => |hits| {
                if (hits.len > max_top_hits_window) return error.InvalidSearchResult;
                for (hits) |h| {
                    if (h.kind.len == 0 or h.key.len == 0) return error.InvalidSearchResult;
                    if (h.score) |sc| if (!std.math.isFinite(sc)) return error.InvalidSearchResult;
                    if (h.source_json) |src| try inspect_mod.validateSourceJson(src);
                }
            },
            .buckets => |buckets| {
                if (buckets.len > max_buckets_wire) return error.InvalidSearchResult;
                for (buckets) |b| {
                    if (b.key == .histogram_float and !std.math.isFinite(b.key.histogram_float)) return error.InvalidSearchResult;
                    if (b.children.len != 0) try validateResultsDepth(b.children, depth + 1, total_nodes);
                }
            },
            .nested => |n| {
                if (n.children.len != 0) try validateResultsDepth(n.children, depth + 1, total_nodes);
            },
        }
        if (res.pipelines.len > max_pipelines) return error.InvalidSearchResult;
        for (res.pipelines) |p| {
            try validateIdent(p.name, error.InvalidSearchResult);
            if (p.value) |v| if (!std.math.isFinite(v)) return error.InvalidSearchResult;
            for (p.values) |mv| if (mv) |v| if (!std.math.isFinite(v)) return error.InvalidSearchResult;
        }
    }
}

// ---------------------------------------------------------------------------
// Wire Serialization (Bounded Depth)
// ---------------------------------------------------------------------------

pub fn writeRequests(w: anytype, reqs: []const Request) !void {
    try validateRequests(reqs);
    try writeRequestsDepth(w, reqs, 0);
}

fn writeRequestKind(w: anytype, kind: RequestKind) !void {
    try w.int(u8, @intFromEnum(kind));
    switch (kind) {
        .filters => |fs| {
            try w.int(u32, std.math.cast(u32, fs.len) orelse return error.InputTooLarge);
            for (fs) |f| {
                try w.blob(f.name);
                try query_mod.write(w, f.query);
            }
        },
        inline else => |v| try values_mod.write(w, v),
    }
}

fn readRequestKind(a: A, r: anytype) !RequestKind {
    const Tag = std.meta.Tag(RequestKind);
    const tag = std.enums.fromInt(Tag, try r.int(u8)) orelse return error.InvalidSearchRequest;
    switch (tag) {
        .filters => {
            const n = try r.count(5);
            if (n == 0 or n > max_filters) return error.InvalidSearchRequest;
            const fs = try a.alloc(FilterSpec, n);
            for (fs) |*f| {
                f.name = try r.blob();
                f.query = try query_mod.read(a, r);
            }
            return .{ .filters = fs };
        },
        inline else => |t| {
            const Child = @FieldType(RequestKind, @tagName(t));
            return @unionInit(RequestKind, @tagName(t), try values_mod.read(Child, a, r));
        },
    }
}

fn writeRequestsDepth(w: anytype, reqs: []const Request, depth: usize) !void {
    if (depth >= max_depth and reqs.len != 0) return error.InvalidSearchRequest;
    try w.int(u32, std.math.cast(u32, reqs.len) orelse return error.InputTooLarge);
    for (reqs) |req| {
        try w.blob(req.name);
        try writeRequestKind(w, req.kind);
        try writeRequestsDepth(w, req.children, depth + 1);
        try values_mod.write(w, req.pipelines);
    }
}

pub fn readRequests(a: A, r: anytype) ![]const Request {
    var total: usize = 0;
    const reqs = try readRequestsDepth(a, r, 0, &total);
    try validateRequests(reqs);
    return reqs;
}

fn readRequestsDepth(a: A, r: anytype, depth: usize, total: *usize) ![]const Request {
    const n = try r.count(4);
    if (n == 0) return &.{};
    if (depth >= max_depth or total.* + n > max_nodes) return error.InvalidSearchRequest;
    total.* += n;
    const out = try a.alloc(Request, n);
    for (out) |*req| {
        const name = try r.blob();
        const kind = try readRequestKind(a, r);
        const children = try readRequestsDepth(a, r, depth + 1, total);
        const pipelines = try values_mod.read([]const PipelineSpec, a, r);
        req.* = .{ .name = name, .kind = kind, .children = children, .pipelines = pipelines };
    }
    return out;
}

pub fn writeResults(w: anytype, results: []const ResultNode) !void {
    try validateResults(results);
    try writeResultsDepth(w, results, 0);
}

fn writeResultsDepth(w: anytype, results: []const ResultNode, depth: usize) !void {
    if (depth >= max_depth and results.len != 0) return error.InvalidSearchResult;
    try w.int(u32, std.math.cast(u32, results.len) orelse return error.OutputTooLarge);
    for (results) |res| {
        try w.blob(res.name);
        try w.int(u64, res.matched_docs);
        try w.int(u64, res.missing_docs);
        try w.int(u64, res.other_docs);
        const exact_flags: u8 = @as(u8, @intFromBool(res.other_docs_exact)) | (if (res.doc_count_error_upper_bound != 0) @as(u8, 2) else 0);
        try w.int(u8, exact_flags);
        if (res.doc_count_error_upper_bound != 0) {
            try w.int(u64, res.doc_count_error_upper_bound);
        }
        try values_mod.write(w, res.after_key_hex);
        try w.int(u8, @intFromEnum(res.payload));
        switch (res.payload) {
            .buckets => |buckets| {
                try w.int(u32, std.math.cast(u32, buckets.len) orelse return error.OutputTooLarge);
                for (buckets) |b| {
                    try values_mod.write(w, b.key);
                    try w.int(u64, b.doc_count);
                    try w.int(u64, b.value_count);
                    try writeResultsDepth(w, b.children, depth + 1);
                }
            },
            .nested => |n| {
                try w.int(u64, n.doc_count);
                try writeResultsDepth(w, n.children, depth + 1);
            },
            inline else => |v| try values_mod.write(w, v),
        }
        try values_mod.write(w, res.pipelines);
    }
}

pub fn readResults(a: A, r: anytype) ![]const ResultNode {
    var total_nodes: usize = 0;
    const out = try readResultsDepth(a, r, 0, &total_nodes);
    try validateResults(out);
    return out;
}

fn readResultsDepth(a: A, r: anytype, depth: usize, total_nodes: *usize) ![]const ResultNode {
    const n = try r.count(4);
    if (n == 0) return &.{};
    if (depth >= max_depth or total_nodes.* + n > max_buckets_wire * 4) return error.InvalidSearchResult;
    total_nodes.* += n;
    const out = try a.alloc(ResultNode, n);
    for (out) |*res| {
        const name = try r.blob();
        const matched_docs = try r.int(u64);
        const missing_docs = try r.int(u64);
        const other_docs = try r.int(u64);
        const exact_raw = try r.int(u8);
        if (exact_raw > 3) return error.InvalidSearchResult;
        const other_docs_exact = (exact_raw & 1) != 0;
        const doc_count_error_upper_bound: u64 = if ((exact_raw & 2) != 0) try r.int(u64) else 0;
        if (other_docs_exact and doc_count_error_upper_bound != 0) return error.InvalidSearchResult;
        const after_key_hex = try values_mod.read(?[]const u8, a, r);
        const Tag = std.meta.Tag(ResultPayload);
        const tag = std.enums.fromInt(Tag, try r.int(u8)) orelse return error.InvalidSearchResult;
        const payload: ResultPayload = switch (tag) {
            .buckets => blk: {
                const bn = try r.count(16);
                if (bn > max_buckets_wire) return error.InvalidSearchResult;
                const buckets = try a.alloc(BucketResult, bn);
                for (buckets) |*b| {
                    const key = try values_mod.read(BucketKey, a, r);
                    const dc = try r.int(u64);
                    const vc = try r.int(u64);
                    const children = try readResultsDepth(a, r, depth + 1, total_nodes);
                    b.* = .{ .key = key, .doc_count = dc, .value_count = vc, .children = children };
                }
                break :blk .{ .buckets = buckets };
            },
            .nested => blk: {
                const dc = try r.int(u64);
                const children = try readResultsDepth(a, r, depth + 1, total_nodes);
                break :blk .{ .nested = .{ .doc_count = dc, .children = children } };
            },
            inline else => |t| @unionInit(ResultPayload, @tagName(t), try values_mod.read(@FieldType(ResultPayload, @tagName(t)), a, r)),
        };
        const pipelines = try values_mod.read([]const PipelineResult, a, r);
        res.* = .{
            .name = name,
            .matched_docs = matched_docs,
            .missing_docs = missing_docs,
            .other_docs = other_docs,
            .other_docs_exact = other_docs_exact,
            .doc_count_error_upper_bound = doc_count_error_upper_bound,
            .after_key_hex = after_key_hex,
            .payload = payload,
            .pipelines = pipelines,
        };
    }
    return out;
}

pub fn cloneRequests(a: A, reqs: []const Request) ![]const Request {
    if (reqs.len == 0) return &.{};
    const out = try a.alloc(Request, reqs.len);
    for (out, reqs) |*dst, src| {
        dst.* = .{
            .name = try a.dupe(u8, src.name),
            .kind = switch (src.kind) {
                .filters => |fs| blk: {
                    const cfs = try a.alloc(FilterSpec, fs.len);
                    for (cfs, fs) |*cf, sf| {
                        cf.* = .{ .name = try a.dupe(u8, sf.name), .query = try values_mod.copy(query_mod.Query, a, sf.query) };
                    }
                    break :blk .{ .filters = cfs };
                },
                inline else => |v, tag| @unionInit(RequestKind, @tagName(tag), try values_mod.copy(@TypeOf(v), a, v)),
            },
            .children = try cloneRequests(a, src.children),
            .pipelines = try values_mod.copy([]const PipelineSpec, a, src.pipelines),
        };
    }
    return out;
}

test "agg_tree request and result wire round-trip and negative validation" {
    const bytes_mod = @import("../client/bytes.zig");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const child_reqs = [_]Request{
        .{ .name = "price_stats", .kind = .{ .stats = .{ .source = .{ .field = "price" }, .extended = true } } },
        .{ .name = "p95", .kind = .{ .percentiles = .{ .source = .{ .field = "price" }, .percents = &.{ 50, 95 }, .mode = .tdigest, .compression = 50 } } },
        .{ .name = "top", .kind = .{ .top_hits = .{ .size = 2, .sorts = &.{.{ .kind = .score, .desc = true }}, .fields = &.{.{ .field = "title" }} } } },
    };
    const reqs = [_]Request{
        .{
            .name = "by_cat",
            .kind = .{ .terms = .{
                .source = .{ .field = "category" },
                .size = 5,
                .metric_order = .{ .child = "price_stats", .metric = .average, .desc = true },
            } },
            .children = &child_reqs,
            .pipelines = &.{
                .{ .name = "total_avg", .operation = .avg_bucket, .source = .{ .metric = .{ .child = "price_stats", .metric = .average } } },
            },
        },
        .{
            .name = "by_month",
            .kind = .{ .histogram = .{
                .source = .{ .field = "created_at" },
                .interval = .{ .calendar = .{ .unit = .month, .time_zone = "Asia/Seoul" } },
                .min_doc_count = 0,
                .is_date = true,
            } },
        },
        .{
            .name = "filtered",
            .kind = .{ .filters = &.{
                .{ .name = "all", .query = .match_all },
            } },
        },
    };

    var buf: [4096]u8 = undefined;
    var w = bytes_mod.Writer{ .bytes = &buf };
    try writeRequests(&w, &reqs);
    var r = bytes_mod.Reader{ .bytes = buf[0..w.offset] };
    const decoded = try readRequests(aa, &r);
    try r.end();
    try std.testing.expectEqual(@as(usize, 3), decoded.len);
    try std.testing.expectEqualStrings("by_cat", decoded[0].name);
    try std.testing.expectEqual(@as(usize, 3), decoded[0].children.len);
    try std.testing.expectEqualStrings("Asia/Seoul", decoded[1].kind.histogram.interval.calendar.time_zone.?);

    const results = [_]ResultNode{
        .{
            .name = "by_cat",
            .matched_docs = 10,
            .missing_docs = 1,
            .other_docs = 2,
            .payload = .{ .buckets = &.{
                .{
                    .key = .{ .term = "books" },
                    .doc_count = 7,
                    .value_count = 7,
                    .children = &.{
                        .{
                            .name = "price_stats",
                            .matched_docs = 7,
                            .missing_docs = 0,
                            .payload = .{ .stats = .{ .count = 7, .sum = .{ .signed = 140 }, .average = 20.0 } },
                        },
                    },
                },
            } },
            .pipelines = &.{.{ .name = "total_avg", .value = 20.0 }},
        },
    };
    var rbuf: [2048]u8 = undefined;
    var rw = bytes_mod.Writer{ .bytes = &rbuf };
    try writeResults(&rw, &results);
    var rr = bytes_mod.Reader{ .bytes = rbuf[0..rw.offset] };
    const decoded_res = try readResults(aa, &rr);
    try rr.end();
    try std.testing.expectEqual(@as(usize, 1), decoded_res.len);
    try std.testing.expectEqualStrings("books", decoded_res[0].payload.buckets[0].key.term);
    try std.testing.expectEqual(@as(f64, 20.0), decoded_res[0].pipelines[0].value.?);

    // Negative: invalid precision 15 rejected
    const bad = [_]Request{.{ .name = "c", .kind = .{ .cardinality = .{ .source = .{ .field = "k" }, .precision = 15 } } }};
    try std.testing.expectError(error.InvalidSearchRequest, validateRequests(&bad));

    // Negative: shard_size == 0 rejected; positive shard_size + doc_count_error_upper_bound round-trips
    const bad_ss = [_]Request{.{ .name = "t", .kind = .{ .terms = .{ .source = .{ .field = "k" }, .shard_size = 0 } } }};
    try std.testing.expectError(error.InvalidSearchRequest, validateRequests(&bad_ss));

    const approx_req = [_]Request{.{ .name = "t", .kind = .{ .terms = .{ .source = .{ .field = "k" }, .size = 10, .shard_size = 40 } } }};
    var abuf: [512]u8 = undefined;
    var aw = bytes_mod.Writer{ .bytes = &abuf };
    try writeRequests(&aw, &approx_req);
    var ar = bytes_mod.Reader{ .bytes = abuf[0..aw.offset] };
    const decoded_approx = try readRequests(aa, &ar);
    try ar.end();
    try std.testing.expectEqual(@as(?u32, 40), decoded_approx[0].kind.terms.shard_size);

    const approx_res = [_]ResultNode{.{
        .name = "t",
        .matched_docs = 100,
        .missing_docs = 0,
        .other_docs = 35,
        .other_docs_exact = false,
        .doc_count_error_upper_bound = 7,
        .payload = .{ .buckets = &.{} },
    }};
    var arbuf: [512]u8 = undefined;
    var arw = bytes_mod.Writer{ .bytes = &arbuf };
    try writeResults(&arw, &approx_res);
    var arr = bytes_mod.Reader{ .bytes = arbuf[0..arw.offset] };
    const decoded_approx_res = try readResults(aa, &arr);
    try arr.end();
    try std.testing.expect(!decoded_approx_res[0].other_docs_exact);
    try std.testing.expectEqual(@as(u64, 7), decoded_approx_res[0].doc_count_error_upper_bound);
}
