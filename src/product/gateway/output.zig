//! Native response preparation runs on CPU/reclaim workers. The transport takes
//! this owner; source/query owners never lend their scratch to socket writes.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const wire = @import("../../protocol/client/root.zig");
pub const Limits = struct { body_bytes: usize, terminal_bytes: usize };
pub const Encoded = struct {
    environment: ?envs.Lease,
    body: ?[]u8,
    terminal: []u8,
    sensitive: bool = false,
    fn create(environment: *envs.Environment, body: ?[]u8, ending_: wire.negotiation.End, limits: Limits) !*Encoded {
        var ending = ending_;
        var count = wire.bytes.Writer{};
        try ending.write(&count);
        // Identity echo is optional. An already accepted Open must not make
        // its durable result unreturnable by repeating a large identity in End.
        if (count.offset > limits.terminal_bytes and ending.identity != null) {
            ending.identity = null;
            count = .{};
            try ending.write(&count);
        }
        if (count.offset > limits.terminal_bytes or (body != null and body.?.len > limits.body_bytes)) return error.ResponseTooLarge;
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const self = try a.create(Encoded);
        errdefer a.destroy(self);
        const terminal = try a.alloc(u8, count.offset);
        errdefer a.free(terminal);
        var w = wire.bytes.Writer{ .bytes = terminal };
        try ending.write(&w);
        self.* = .{ .environment = lease, .body = body, .terminal = terminal };
        return self;
    }
    pub fn ingest(environment: *envs.Environment, value: wire.ingestion.Progress, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn schema(environment: *envs.Environment, value: wire.schema.Result, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn membership(environment: *envs.Environment, value: wire.membership.Result, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn owner(environment: *envs.Environment, value: wire.owner.Result, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn layout(environment: *envs.Environment, value: wire.layout.Result, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn backup(environment: *envs.Environment, value: wire.backup.BackupResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn verifyBackup(environment: *envs.Environment, value: wire.backup.VerifyResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn restore(environment: *envs.Environment, value: wire.backup.RestoreResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn byQuery(environment: *envs.Environment, value: wire.lifecycle.ByQueryResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn rotateKey(environment: *envs.Environment, value: wire.lifecycle.RotateKeyResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn collectionInfo(environment: *envs.Environment, value: wire.collection.CollectionInfo, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn collectionList(environment: *envs.Environment, value: wire.collection.ListResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn collectionGet(environment: *envs.Environment, value: wire.collection.GetResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn collectionUpdate(environment: *envs.Environment, value: wire.collection.UpdateResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn collectionDrop(environment: *envs.Environment, value: wire.collection.DropResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn analyze(environment: *envs.Environment, value: wire.collection.AnalyzeResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn iamAuth(environment: *envs.Environment, value: wire.iam.AuthResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn iamPrincipal(environment: *envs.Environment, value: wire.iam.PrincipalInfo, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn iamRoleList(environment: *envs.Environment, value: wire.iam.RoleListResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn iamRole(environment: *envs.Environment, value: wire.iam.RoleView, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn iamUserList(environment: *envs.Environment, value: wire.iam.UserListResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn iamUser(environment: *envs.Environment, value: wire.iam.UserView, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn iamApiKeyList(environment: *envs.Environment, value: wire.iam.ApiKeyListResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn iamCreateApiKey(environment: *envs.Environment, value: wire.iam.CreateApiKeyResult, limits: Limits) !*Encoded {
        const enc = try encodeDirectObserved(environment, value, limits);
        enc.sensitive = true;
        return enc;
    }
    pub fn iamDelete(environment: *envs.Environment, value: wire.iam.DeleteResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn adminClusterOverview(environment: *envs.Environment, value: wire.admin_obs.ClusterOverviewResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn adminJobList(environment: *envs.Environment, value: wire.admin_obs.JobListResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn adminBackupList(environment: *envs.Environment, value: wire.admin_obs.BackupListResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    pub fn adminLogList(environment: *envs.Environment, value: wire.admin_obs.LogListResult, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, value, limits);
    }
    fn encodeDirectObserved(environment: *envs.Environment, value: anytype, limits: Limits) !*Encoded {
        var measured = wire.bytes.Writer{};
        try value.write(&measured);
        if (measured.offset > limits.body_bytes) return error.ResponseTooLarge;
        const body = try environment.allocator.alloc(u8, measured.offset);
        errdefer {
            if (@TypeOf(value) == wire.iam.CreateApiKeyResult) std.crypto.secureZero(u8, body);
            environment.allocator.free(body);
        }
        var writer = wire.bytes.Writer{ .bytes = body };
        try value.write(&writer);
        return create(environment, body, .{ .status = .observed, .code = .ok }, limits);
    }
    /// Direct HLC mutation terminal encoding (zero legacy `gateway/service.zig` dependency).
    pub fn mutationDirect(
        environment: *envs.Environment,
        identity: []const u8,
        applied: bool,
        entity: wire.types.EntityMetadata,
        rejection: wire.types.Rejection,
        original_digest: [32]u8,
        version: wire.types.WriteVersion,
        limits: Limits,
    ) !*Encoded {
        var metadata: [65]u8 = undefined;
        var w = wire.bytes.Writer{ .bytes = &metadata };
        if (applied) {
            try wire.methods.writeEntityMetadata(&w, entity);
        } else {
            try w.int(u8, @backingInt(rejection));
        }
        return create(environment, null, .{
            .status = if (applied) .applied else .rejected,
            .code = if (applied) .ok else .condition_failed,
            .identity = identity,
            .original_digest = original_digest,
            .version = if (applied) version else null,
            .metadata = metadata[0..w.offset],
        }, limits);
    }
    /// Empty observed terminal (for methods with `hasResultBody() == false`, e.g. `close_page`).
    pub fn emptyObserved(environment: *envs.Environment, limits: Limits) !*Encoded {
        return create(environment, null, .{ .status = .observed, .code = .ok }, limits);
    }
    /// Pre-encoded observed response body (for O(1) idempotent `next_page` replay).
    pub fn rawObserved(environment: *envs.Environment, raw_body: []const u8, limits: Limits) !*Encoded {
        if (raw_body.len > limits.body_bytes) return error.ResponseTooLarge;
        const body = try environment.allocator.dupe(u8, raw_body);
        errdefer environment.allocator.free(body);
        return create(environment, body, .{ .status = .observed, .code = .ok }, limits);
    }
    /// Direct HLC search result encoding (zero legacy `query/coordinator.zig` dependency).
    pub fn searchDirect(environment: *envs.Environment, value: wire.types.SearchResult, limits: Limits) !*Encoded {
        var count = wire.bytes.Writer{};
        try wire.methods.writeSearchResultTrustedSource(&count, value);
        if (count.offset > limits.body_bytes) return error.ResponseTooLarge;
        const body = try environment.allocator.alloc(u8, count.offset);
        errdefer environment.allocator.free(body);
        var w = wire.bytes.Writer{ .bytes = body };
        try wire.methods.writeSearchResultUnchecked(&w, value);
        return create(environment, body, .{ .status = .observed, .code = .ok }, limits);
    }
    /// Direct HLC Point-GET entity result encoding (`ZS-292`).
    pub fn entityDirect(environment: *envs.Environment, value: wire.types.GetEntityResult, limits: Limits) !*Encoded {
        var count = wire.bytes.Writer{};
        try wire.methods.writeGetEntityResult(&count, value);
        if (count.offset > limits.body_bytes) return error.ResponseTooLarge;
        const body = try environment.allocator.alloc(u8, count.offset);
        errdefer environment.allocator.free(body);
        var w = wire.bytes.Writer{ .bytes = body };
        try wire.methods.writeGetEntityResult(&w, value);
        return create(environment, body, .{ .status = .observed, .code = .ok }, limits);
    }
    /// Direct routing projection encoding from `MetaState` placements.
    pub fn routesDirect(environment: *envs.Environment, projection: wire.routing.Projection, limits: Limits) !*Encoded {
        return encodeDirectObserved(environment, projection, limits);
    }
    pub fn unresolved(environment: *envs.Environment, identity: []const u8, limits: Limits) !*Encoded {
        return create(environment, null, .{ .status = .observed, .code = .ok, .identity = identity, .metadata = &.{0} }, limits);
    }
    pub fn destroy(self: *Encoded) void {
        const a = self.environment.?.allocator();
        if (self.body) |body| {
            if (self.sensitive) std.crypto.secureZero(u8, body);
            a.free(body);
        }
        a.free(self.terminal);
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
    }
};
test "query shutdown while waiting for admission reports an unavailable service" {
    try std.testing.expectEqual(wire.types.Code.unavailable, errorCode(error.QueryClosed));
}

pub fn errorCode(err: anyerror) wire.types.Code {
    return switch (err) {
        error.Unauthorized => .unauthorized,
        error.Forbidden, error.PrivilegeEscalation => .forbidden,
        error.WrongDomain, error.InvalidWriteVersion => .wrong_domain,
        error.IdentityCollision, error.CollectionAlreadyExists, error.LastSuperadminProtected, error.BuiltinRoleImmutable => .identity_conflict,
        error.Moved => .moved,
        error.UnsupportedMethod, error.UnsupportedCapability => .unsupported_capability,
        error.StaleCursor => .stale_page,
        error.ObservationCancelled, error.SearchCancelled, error.Cancelled => .cancelled,
        error.DeadlineExceeded, error.ObservationTimedOut => .deadline_exceeded,
        error.InputWorkspaceExceeded, error.InputTooLarge, error.EntryTooLarge, error.FrameTooLarge, error.RecordTooLarge, error.NativePlanTooLarge, error.NativeCompletionTooLarge, error.ResponseTooLarge, error.ValueLimitExceeded => .input_too_large,
        error.ControlMessageTooLarge, error.QueryTooComplex, error.TooManyTerms, error.TooManyLeaves, error.VisitLimit, error.CostTooLarge, error.ScriptStackExceeded, error.DataHeapPressure, error.HeapPressure, error.NativeFilePressure, error.DiskFloodStage, error.ReverseBackpressure, error.NoSpaceLeft, error.JournalSpaceExhausted, error.OutOfMemory, error.GatewayCapacity, error.ReadCapacity, error.QueryAdmissionCapacity, error.ControlCapacity, error.TooManyReaders => .resource_exhausted,
        error.GatewayClosing, error.IngestClosing, error.ControlClosing, error.SourceClosed, error.SourceUnavailable, error.StaleBinding, error.SearchNotReady, error.QueryClosed, error.ReadUnavailable, error.StaleView, error.ApplicationStopped, error.ShardUnavailable, error.ShardFenced, error.TopologyFrozen, error.TopologyBusy, error.IncompleteCoverage, error.SnapshotNotReady, error.StaleSnapshot, error.UnknownShard, error.ShardNotLocal, error.NodeStopped, error.NotLeader, error.RemoteRpcFailed, error.StatisticsTermCoverage, error.InvalidCorpusCounters, error.InvalidAggregateResult, error.InvalidCandidates, error.InvalidReadResult, error.DuplicateEntity, error.MissingNativeMapping, error.IncompleteLookup, error.DuplicateLookupResult => .unavailable,
        error.IngestResultCapacity => .input_too_large,
        error.UnknownSourceScope, error.OwnerTaskNotFound, error.InvalidOwnerRequest, error.UnknownOwnerNode, error.LayoutTaskNotFound, error.InvalidLayoutRequest, error.UnknownLayoutNode, error.MembershipTaskNotFound, error.InvalidMembershipRequest, error.UnknownMembershipNode, error.InvalidMembershipTarget, error.SchemaTaskNotFound, error.InvalidSchemaRequest, error.InvalidSchemaDefinition, error.NonCanonicalSchemaDefinition, error.InvalidSchemaTransform, error.InvalidCollectionRequest, error.InvalidAnalyzeRequest, error.InvalidIamRequest, error.InvalidAdminObsRequest, error.UnknownRole, error.PasswordRequired, error.InsufficientNodes, error.UnknownAnalyzer, error.InvalidAnalyzerConfig, error.DuplicateAnalyzer, error.DuplicateField, error.InvalidFilterIndex, error.InvalidJsonConfig, error.InvalidBinaryField, error.UnsupportedMultiValueType, error.InvalidFastField, error.InvalidOffsetsField, error.InvalidSynonymField, error.UnsupportedIndexTokenGraph, error.MissingAnalyzerProvider, error.MissingAnalyzerNormalizer, error.AnalyzerProviderVersionMismatch, error.IngestNotFound, error.UnknownIngestSession, error.InvalidIngestInput, error.InvalidIngestCursor, error.EmptyInputPage, error.EmptyIngestKinds, error.EmptyIngestKind, error.DuplicateIngestKind, error.BackupTaskNotFound, error.RestoreTaskNotFound, error.InvalidBackupRequest, error.InvalidRestoreRequest, error.InvalidRepoPath, error.RepoNotFound, error.BackupNotFound, error.CorruptBackupManifest, error.CorruptBackupBlob, error.MissingBackupBlob, error.UnsupportedBackupVersion, error.MissingEncryptionKey, error.InvalidMasterKey, error.CorruptKeyEnvelope, error.PlaintextFileInEncryptedStore, error.InvalidTtl, error.ConflictingTtl, error.InvalidPatchIncrement, error.NumericUnderflow, error.ByQueryTaskNotFound, error.InvalidByQueryRequest, error.InvalidLifecycleRequest => .invalid_input,
        error.EmptyReadScope, error.ClockSkewExceeded, error.LogicalOverflow, error.InvalidPageSize, error.InvalidPageSequence, error.PageIdentityConflict, error.InvalidRelationPlan, error.InvalidRelationScope, error.InvalidRelationEvidence, error.InvalidValuePlan, error.InvalidValueType, error.InvalidValueIndex, error.UnknownModel, error.DuplicateModel, error.UnknownSimilarity, error.MissingScore, error.InvalidScore, error.Overflow, error.InvalidCharacter, error.NumericOverflow, error.NumericPrecisionLoss, error.JsonNumericPrecisionLoss, error.InvalidJson, error.JsonTooComplex, error.TermTooLong, error.ScriptDivisionByZero, error.ScriptNumericOverflow, error.InvalidScript, error.InvalidExpression, error.InvalidPredicate, error.InvalidSortPlan, error.InvalidQueryPlan, error.SelectorRequired, error.MultiValuedField, error.UnexpectedSelector, error.NotJsonField, error.NotNumeric, error.NotNumericField, error.NotStringFastField, error.NotVector, error.NoApproximateIndex, error.InvalidDimensions, error.InvalidAnnOptions, error.InvalidSparseModifier, error.InvalidSpatialSource, error.InvalidPoint, error.InvalidGeometry, error.InvalidIpAddress, error.InvalidColumnField, error.InvalidQueryGraph, error.InvalidReadRequest, error.InvalidInput, error.InvalidSearchRequest, error.UnknownEntityKind, error.InvalidEntityKey, error.UnknownField, error.OffsetsNotIndexed, error.FieldNotStored, error.InvalidExplanation, error.InvalidValue, error.InvalidMutation, error.TruncatedInput, error.TrailingInput, error.ConflictingFieldEdits, error.ConflictingReferenceEdits, error.DuplicateReference, error.ExpectedMultiValueArray, error.ExpectedString, error.FieldTypeMismatch, error.InvalidBinary, error.InvalidClear, error.InvalidCondition, error.InvalidDecimal, error.InvalidDocument, error.InvalidEntityKind, error.InvalidFields, error.InvalidMutationBody, error.InvalidNumber, error.InvalidNumberIndex, error.InvalidObjectOrder, error.InvalidOperation, error.InvalidOptional, error.InvalidPackedNumbers, error.InvalidReferenceField, error.InvalidReferences, error.InvalidSearchMode, error.InvalidTarget, error.InvalidUtf8, error.InvalidValueTag, error.MissingBody, error.NonIntegralNumber, error.SchemaChanged, error.UnexpectedBody, error.UnknownInputProperty, error.UnknownReference, error.UnsupportedQuery, error.WrongEntityKind, error.WrongTargetKind, error.InvalidCorpus, error.InvalidLookupKeys, error.InvalidDirection, error.UnsupportedQueryOp, error.WrongShardCommand, error.InvalidVector, error.InvalidQuery, error.InvalidVectorCorpus, error.InvalidQueryBudget, error.InvalidGeo => .invalid_input,
        else => .internal_failure,
    };
}

/// True when `err` definitively occurred BEFORE proposal/execution ownership
/// transferred, so clients receive `.not_accepted` (`outcome_unknown = false`).
pub fn isPreProposalRejection(err: anyerror) bool {
    if (err == error.TopologyFrozen or err == error.DiskFloodStage or err == error.ReverseBackpressure) return true;
    return switch (errorCode(err)) {
        .unauthorized, .forbidden, .wrong_domain, .invalid_input, .unsupported_capability, .input_too_large, .identity_conflict, .moved => true,
        else => false,
    };
}
