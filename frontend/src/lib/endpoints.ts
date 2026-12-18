/** Typed wrappers over the API client, one per contract operation used by the UI. */
import { api, apiUrl, type Query } from "./api";
import type { AssessmentOut, AuditEventOut, DashboardSummary, ExecutiveReport, FacetsOut, FindingBrief, FindingDetail, GroupDetail, GroupListItem, IdentityDetail, IdentityListItem, LatestAssessments, LoginRequest, MeResponse, MemberCreateRequest, MemberOut, MemberUpdateRequest, Page, RuleOut, StatusChangeRequest } from "./types";

const enc = encodeURIComponent;

export const endpoints = {
  // auth
  login: (body: LoginRequest) => api.post<MeResponse>("/auth/login", body, { skipAuthRedirect: true }),
  logout: () => api.post<void>("/auth/logout", undefined, { skipAuthRedirect: true }),
  me: (signal?: AbortSignal) => api.get<MeResponse>("/auth/me", { signal }),

  // dashboard
  dashboard: (assessmentId?: string, signal?: AbortSignal) =>
    api.get<DashboardSummary>("/dashboard/summary", { query: { assessment_id: assessmentId }, signal }),

  // assessments
  assessments: (query: Query, signal?: AbortSignal) => api.get<Page<AssessmentOut>>("/assessments", { query, signal }),
  latestAssessments: (signal?: AbortSignal) => api.get<LatestAssessments>("/assessments/latest", { signal }),
  assessment: (id: string, signal?: AbortSignal) => api.get<AssessmentOut>(`/assessments/${enc(id)}`, { signal }),
  /** 202: returns the assessment in `processing` state; poll with waitForAssessment(). */
  runDemoAssessment: (name?: string) => api.post<AssessmentOut>("/assessments/demo", name ? { name } : {}),

  // identities
  identities: (query: Query, signal?: AbortSignal) => api.get<Page<IdentityListItem>>("/identities", { query, signal }),
  identityFacets: (signal?: AbortSignal) => api.get<FacetsOut>("/identities/facets", { signal }),
  identity: (id: string, signal?: AbortSignal) => api.get<IdentityDetail>(`/identities/${enc(id)}`, { signal }),

  // groups
  groups: (query: Query, signal?: AbortSignal) => api.get<Page<GroupListItem>>("/groups", { query, signal }),
  group: (id: string, signal?: AbortSignal) => api.get<GroupDetail>(`/groups/${enc(id)}`, { signal }),

  // findings
  findings: (query: Query, signal?: AbortSignal) => api.get<Page<FindingBrief>>("/findings", { query, signal }),
  finding: (id: string, signal?: AbortSignal) => api.get<FindingDetail>(`/findings/${enc(id)}`, { signal }),
  changeFindingStatus: (id: string, body: StatusChangeRequest) =>
    api.patch<FindingDetail>(`/findings/${enc(id)}/status`, body),
  addFindingNote: (id: string, body: string) => api.post<FindingDetail>(`/findings/${enc(id)}/notes`, { body }),

  // rules & reports
  rules: (signal?: AbortSignal) => api.get<RuleOut[]>("/rules", { signal }),
  executiveReport: (assessmentId?: string, signal?: AbortSignal) =>
    api.get<ExecutiveReport>("/reports/executive", { query: { assessment_id: assessmentId }, signal }),

  // admin
  members: (signal?: AbortSignal) => api.get<MemberOut[]>("/members", { signal }),
  createMember: (body: MemberCreateRequest) => api.post<MemberOut>("/members", body),
  updateMember: (membershipId: string, body: MemberUpdateRequest) =>
    api.patch<MemberOut>(`/members/${enc(membershipId)}`, body),
  auditEvents: (query: Query, signal?: AbortSignal) =>
    api.get<Page<AuditEventOut>>("/audit-events", { query, signal }),
};

/** Plain same-origin download URLs (GET, cookie auth) for report files. */
export const downloads = {
  executivePdf: (assessmentId?: string) => apiUrl("/reports/executive.pdf", { assessment_id: assessmentId }),
  technicalPdf: (assessmentId?: string) => apiUrl("/reports/technical.pdf", { assessment_id: assessmentId }),
  findingsCsv: (assessmentId?: string) => apiUrl("/reports/findings.csv", { assessment_id: assessmentId }),
};
