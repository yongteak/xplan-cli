//! `XPlanner` v2 순수 도메인 모델, Fractional Indexing, RBAC/S4, 불변식 검증기 및 동시성 커맨드 정의.

pub mod access_models;
pub mod error;
pub mod extended;
pub mod human_key;
pub mod invariants;
pub mod model;
pub mod notifications;
pub mod org_models;
pub mod rank;
pub mod rbac;

pub use access_models::{
    AcceptInviteResult, AccessRequestRecord, ApproveAccessRequestInput, AuditLogItem,
    AuditLogQuery, BreakGlassInput, BreakGlassResult, BulkPauseSharesResult,
    CancelAccountDeletionInput, ChangePasswordInput, CreateAccessRequestInput, CreateInviteItem,
    CreateInvitesInput, CreatePatInput, CreatePatResult, CreatePlanShareInput,
    CreatePlanShareResult, CreatedInviteResult, DeleteAccountRequestInput,
    DeleteAccountRequestResult, DeviceApproveInput, DeviceApproveResult, DeviceAuthRow,
    DeviceInitInput, DeviceInitResult, DevicePollInput, DevicePollResult, InviteLinkPreview,
    InviteTokenPreview, MemberImpactSummary, PatAuthRecord, PatSummary, PatchInviteInput,
    PatchPlanShareInput, PatchProfileInput, PatchWorkspaceMemberInput, PlanInviteSummary,
    PlanMemberRecord, PlanShareInternal, PlanShareRecord, PublicShareOpenInput,
    PublicShareOpenResult, ReauthInput, ReauthResult, RejectAccessRequestInput,
    RotatePlanShareResult, RotateRecoveryKeyInput, RotateRecoveryKeyResult, SessionSummary,
    TransferOwnershipInput, UpsertInviteLinkInput, UpsertPlanMemberInput,
    WorkspaceInviteLinkRecord, WorkspaceInviteLinkResponse, WorkspaceMemberRecord,
};
pub use error::DomainError;
pub use extended::{
    CommentRecord, CreateCommentInput, CreateDocumentInput, CreateExecutionTaskInput,
    CreateGateTagInput, CreateIntakeInput, CreateRecordInput, CreateSnapshotInput, DocumentDetail,
    DocumentSummary, ExecutionTaskRecord, FinanceBudgetRecord, FinanceCostActualRecord,
    FinanceSolutionRecord, FinanceTaskCostRecord, GateTagRecord, IntakeItem, PatchDocumentInput,
    PatchExecutionTaskInput, PatchGateTagInput, PatchRecordInput, PlanFinancialsResponse,
    PlanSnapshotRecord, RecordItem, UpsertFinanceBudgetInput,
};
pub use human_key::{
    compute_wbs_outline_keys, format_document_key, format_execution_task_key, format_intake_key,
    format_record_key, parse_human_key, validate_custom_code, BriefBlockedGate,
    BriefExecutionCounts, BriefExecutionSummary, BriefFinancialSummary, BriefLatestWeekly,
    BriefMilestone, BriefPlanInfo, BriefRaidItem, BriefTruncationInfo, BriefWbsItem,
    CapabilityActorInfo, CapabilityPlanInfo, CapabilityWorkspaceInfo, MetaCapabilitiesResponse,
    MutationDryRunResult, ParsedHumanKey, PlanBriefResponse, PlanCapabilities, ResolveCandidate,
    ResolveKeyResponse, ServerFeaturesInfo,
};
pub use model::{
    AttachmentEntityType, AttachmentMeta, AuditLogEntry, AuthSessionRecord, ConflictPolicy,
    DomainCommand, MutationApplyResult, MutationBatch, OpLogEntry, PlanChangesResponse,
    PlanCoreResponse, PlanInviteRecord, PlanSummary, Sensitivity, StorageProvider, UserAuthRecord,
    UserProfile, UserStatus, WbsDependencyRecord, WbsTaskRecord, WorkspaceBootstrapResponse,
    WorkspaceSummary, PAT_TOKEN_PREFIX,
};
pub use notifications::{
    NotificationActionResult, NotificationCategory, NotificationListQuery,
    NotificationListResponse, NotificationPreference, NotificationPreferencesResponse,
    NotificationReadAllInput, NotificationReadAllResult, NotificationRecord,
    NotificationRetentionCutoffs, PutNotificationPreferencesInput, UpsertNotificationInput,
    WbsTaskNotificationSnapshot,
};
pub use org_models::{
    AcceptIntakeToTaskResult, BulkUpsertResourcesInput, ChecklistItemRecord, ClonePlanInput,
    CloseWeeklyInput, CreateChecklistItemInput, CreateCostActualInput, CreateEntityLinkInput,
    CreateResourceAssignmentInput, CreateResourceInput, CreateSolutionInput,
    CreateStakeholderInput, CreateTaskFromRecordInput, CreateTeamInput,
    CreateWorkFromDocumentInput, CreateWorkspaceInput, EntityAssigneeRecord, EntityLabelRecord,
    EntityLinkRecord, FinanceAssignmentRateRecord, GlobalHomeResponse, GlobalListResponse,
    GlobalPortfolioResponse, GlobalQueryParams, ImportPlanInput, ImportPlanResult,
    MemberProfileResponse, PatchChecklistItemInput, PatchCostActualInput, PatchIntakeInput,
    PatchPlanInput, PatchResourceAssignmentInput, PatchResourceInput, PatchSolutionInput,
    PatchStakeholderInput, PatchTeamInput, PatchWorkspaceInput, PlanChromePayload,
    PlanChromeRecord, PlanHistoryQuery, PlanHistoryResponse, PlanRealtimeEvent,
    PutAssignmentRatesInput, PutCostActualsBatchInput, PutEntityAssigneesInput,
    PutEntityLabelsInput, PutRaciBatchInput, PutRaciEntryInput, PutResourceAssignmentsBatchInput,
    PutSolutionsBatchInput, PutStakeholdersBatchInput, PutTaskCostsInput, PutWeeklyDraftInput,
    RaciEntryRecord, RaiseIssueInput, ResourceAssignmentRecord, ResourceRateRecord, ResourceRecord,
    SetTeamMembersInput, StakeholderRecord, SupersedeRecordInput, TeamRecord, TrashWorkspaceInput,
    UndoPlanInput, UndoPlanResult, UpsertAssignmentRateInput, UpsertResourceRateInput,
    UpsertTaskCostInput, WeeklyDraftRecord, WorkspaceChromePayload,
};
pub use rank::Rank;
pub use rbac::{
    redact_s4_financial_json, DocumentEditContext, PlanAccessContext, PlanLifecycle, PlanRole,
    RecordEditContext, WorkspaceRole,
};
