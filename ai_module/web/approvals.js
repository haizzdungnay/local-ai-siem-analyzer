/* ai_module/web/approvals.js — Strictly DOM-safe (textContent/createElement only) Web Approval UI (R5.1 / #24) */
(function () {
  'use strict';

  const THEME_STORAGE_KEY = 'wazuh-ai-theme';
  const LANG_STORAGE_KEY = 'wazuh-ai-approval-lang';

  const I18N = {
    vi: {
      pageTitle: 'Phê duyệt Remediation - Wazuh AI Analyst',
      hdrSubtitle: 'Web Approval · Hai bước & Step-up',
      navDashboard: 'Dashboard',
      navSecurityTests: 'Kiểm thử DVWA',
      lblLang: 'Ngôn ngữ',
      lblTheme: 'Giao diện',
      themeDark: 'Tối',
      themeLight: 'Sáng',
      authEyebrow: 'Xác thực nội bộ',
      authHeading: 'Phiên Operator & Step-Up Reauth',
      authDesc: 'Mở trang hoặc GET chỉ đọc; mọi mutation đều yêu cầu session cookie, role và X-CSRF-Token.',
      authDisabled: 'operator_auth.enabled đang TẮT (mặc định loopback an toàn). Các endpoint phê duyệt bị khóa fail-closed cho đến khi quản trị viên bật cấu hình này.',
      loggedOut: 'Chưa đăng nhập',
      loggedIn: 'Đã đăng nhập',
      lblUsername: 'Tên đăng nhập',
      lblPassword: 'Mật khẩu',
      loginBtn: 'Đăng nhập',
      reauthHeading: 'Xác thực lại (Step-Up Reauth)',
      reauthHelp: 'Hành động rủi ro trung bình (vd. block IP tạm thời) yêu cầu xác thực lại mật khẩu trong cửa sổ tươi.',
      lblReauthPass: 'Mật khẩu hiện tại',
      reauthBtn: 'Xác thực lại (Step-Up)',
      sessionActionsHeading: 'Quản lý phiên',
      sessionActionsHelp: 'Đăng xuất hoặc thu hồi toàn bộ phiên và challenge đang hoạt động của tài khoản.',
      logoutBtn: 'Đăng xuất phiên này',
      revokeAllBtn: 'Thu hồi tất cả phiên',
      auditSummary: 'Nhật ký xác thực (chỉ admin/approver)',
      refreshAuditBtn: 'Tải nhật ký auth',
      runtimeEyebrow: 'Kiểm soát an toàn',
      runtimeHeading: 'Kill Switch & Phục hồi',
      refreshAllBtn: 'Làm mới toàn bộ',
      killSwitchHeading: 'Dừng khẩn (Kill Switch)',
      lblKillReason: 'Lý do',
      killOnBtn: 'Bật Kill Switch',
      killOffBtn: 'Tắt Kill Switch (cần Step-Up)',
      recoveryHeading: 'Reconcile sau Restore DB',
      lblRecoveryNote: 'Ghi chú reconcile',
      reconcileBtn: 'Xác nhận Reconcile Recovery (cần Step-Up)',
      plansEyebrow: 'Quy trình duyệt 2 bước',
      plansHeading: 'Danh sách Kế hoạch Remediation',
      refreshPlansBtn: 'Tải lại danh sách',
      planDetailEmpty: 'Chọn một kế hoạch ở bảng trên để xem chi tiết, diff phiên bản và thực hiện duyệt 2 bước.',
      detailEyebrow: 'Chi tiết kế hoạch bất biến',
      detailTitle: 'Chi tiết kế hoạch',
      step1Title: 'Bước 1: Review kế hoạch',
      step1Desc: 'Review chỉ tạo one-time challenge trên bộ nhớ phiên; không tự enqueue hay thực thi.',
      step1Btn: 'Bước 1: Review & Tạo Challenge',
      step2Title: 'Bước 2: Confirm thực thi',
      step2Btn: 'Bước 2: Confirm Thực Thi',
      lblPlanReason: 'Lý do Reject / Revoke',
      rejectBtn: 'Từ chối (Reject)',
      revokeBtn: 'Thu hồi (Revoke)',
      grantsEyebrow: 'Cấp quyền đọc có giới hạn',
      grantsHeading: 'Dynamic Tool Grants',
      accessReqHeading: 'Yêu cầu cấp Tool (Access Requests)',
      activeGrantsHeading: 'Grants đã cấp',
      executionsEyebrow: 'Trạng thái thực thi & Audit',
      executionsHeading: 'Executions, Rollback & Events',
      eventsHeading: 'Sự kiện Remediation (Immutable Ledger)',
      viewPlan: 'Xem chi tiết',
      noData: 'Chưa có dữ liệu.',
      remediationOffBadge: 'Remediation: TẮT (Dry-run khóa)',
      remediationOnBadge: 'Remediation: BẬT',
      killSwitchOnBadge: 'KILL SWITCH ĐANG BẬT',
      recoveryReqBadge: 'CẦN RECONCILE RECOVERY',
      stepUpFresh: 'Step-up tươi hợp lệ tới',
      stepUpMissing: 'Chưa xác thực step-up (hoặc đã hết hạn)',
      thAuditTime: 'Thời gian',
      thAuditEvent: 'Sự kiện',
      thAuditOperator: 'Operator',
      thAuditOutcome: 'Kết quả',
      thAuditReason: 'Lý do',
      thPlanId: 'Plan ID',
      thPlanVer: 'Phiên bản',
      thPlanTarget: 'Đích (Agent / IP)',
      thPlanRisk: 'Rủi ro',
      thPlanStatus: 'Trạng thái',
      thPlanExpiry: 'Hết hạn',
      thPlanAction: 'Thao tác',
      dtPlanId: 'Plan ID',
      dtPlanVer: 'Phiên bản',
      dtPlanSha: 'Plan SHA-256',
      dtPlanRisk: 'Rủi ro / Step-Up',
      dtPlanExpiry: 'Hết hạn (UTC)',
      dtPlanTarget: 'Đích & Inventory',
      dtEvidenceFreshness: 'Độ tươi evidence',
      evidenceRemaining: 'Còn {s}s (ngưỡng {max}s tính từ lúc tạo plan)',
      evidenceExpiringSoon: 'sắp hết hạn, hãy Review + Confirm ngay',
      evidenceStale: 'Đã quá hạn (ngưỡng {max}s): worker sẽ dừng ở evidence_stale và không thực thi. Chạy lại điều tra rồi nộp plan mới.',
      evidenceExecutionStale: 'Execution đã dừng ở paused_for_reapproval (evidence_stale), chưa thực thi gì. Chạy lại điều tra, nộp plan_version tiếp theo rồi duyệt ngay.',
      evidenceClosed: 'Không còn chờ duyệt (ngưỡng {max}s).',
      thReqId: 'Request ID',
      thReqTool: 'Tool',
      thReqScope: 'Phạm vi (Scope)',
      thReqStatus: 'Trạng thái',
      thReqAction: 'Quyết định',
      thGrantId: 'Grant ID',
      thGrantTool: 'Tool & Loại',
      thGrantUses: 'Lượt dùng',
      thGrantStatus: 'Trạng thái',
      thGrantExpiry: 'Hết hạn',
      thGrantAction: 'Thao tác',
      thExecId: 'Execution ID',
      thExecPlan: 'Plan ID',
      thExecStatus: 'Trạng thái',
      thExecMode: 'Chế độ',
      thExecCleanup: 'Cleanup / Rollback',
      thExecAction: 'Điều khiển',
      thEvtTime: 'Thời gian',
      thEvtType: 'Loại sự kiện',
      thEvtActor: 'Tác nhân',
      thEvtOutcome: 'Kết quả',
      thEvtReason: 'Lý do',
      stepUpRequiredNotice: 'Kế hoạch yêu cầu Step-Up Reauth qua kênh Web Host trước khi Confirm.',
      stepUpUnsupportedNotice: 'Kế hoạch rủi ro cao chưa hỗ trợ step-up MFA trong phạm vi MVP (bị từ chối).',
      stepUpOkNotice: 'Đã thỏa mãn chính sách step-up trên phiên hiện tại.',
      challengeReady: 'Challenge hợp lệ đã sẵn sàng trong bộ nhớ phiên cho Step 2.',
      challengeMissing: 'Chưa có challenge trong phiên này. Hãy hoàn thành Bước 1 (Review) trước.',
      diffTitle: 'So sánh thay đổi phiên bản (Diff)',
      noDiff: 'Đây là phiên bản đầu tiên (chưa có bản cũ để so sánh).',
      effectsTitle: 'Tác động dự kiến (Effects)',
      rollbackTitle: 'Rollback & Cleanup',
      evidenceRefsTitle: 'Bằng chứng cho phép (Evidence refs)',
      evidenceSnapshotLabel: 'Snapshot SHA-256',
      noEvidenceRefs: 'Plan không có receipt bằng chứng nào.',
      missingEvidenceTitle: 'Bằng chứng còn thiếu / Lưu ý độ tươi',
      noMissingEvidence: 'Đầy đủ bằng chứng xác minh, không phát hiện thiếu sót trong snapshot.',
      reapprovalTitle: 'Điều kiện bắt buộc xin duyệt lại',
      grantApprove: 'Cấp quyền (Grant)',
      grantDeny: 'Từ chối (Deny)',
      grantRevoke: 'Thu hồi Grant',
      reconcileExec: 'Reconcile',
      cleanupExec: 'Chạy Cleanup',
      loginOk: 'Đăng nhập thành công.',
      reauthOk: 'Xác thực lại Step-Up thành công; phiên và CSRF token đã được xoay vòng.',
      logoutOk: 'Đã đăng xuất.',
      revokeAllOk: 'Đã thu hồi toàn bộ phiên và challenge liên kết.',
      reviewOk: 'Bước 1 (Review) hoàn tất. Đã nhận challenge dùng 1 lần (chưa enqueue thực thi).',
      confirmOk: 'Bước 2 (Confirm) thành công! Đã tạo 1 bản ghi thực thi.',
      rejectOk: 'Đã từ chối kế hoạch.',
      revokeOk: 'Đã thu hồi kế hoạch.',
      killSwitchOnOk: 'Đã BẬT Kill Switch.',
      killSwitchOffOk: 'Đã TẮT Kill Switch.',
      recoveryOk: 'Đã hoàn tất reconcile recovery.',
      grantDecidedOk: 'Đã cập nhật quyết định tool access request.',
      grantRevokedOk: 'Đã thu hồi tool grant.',
      execReconciledOk: 'Đã chạy reconcile cho execution.',
      execCleanupOk: 'Đã chạy cleanup cho execution.',
    },
    en: {
      pageTitle: 'Remediation Approvals - Wazuh AI Analyst',
      hdrSubtitle: 'Web Approval · Two-Step & Step-Up',
      navDashboard: 'Dashboard',
      navSecurityTests: 'DVWA Tests',
      lblLang: 'Language',
      lblTheme: 'Theme',
      themeDark: 'Dark',
      themeLight: 'Light',
      authEyebrow: 'Local Authentication',
      authHeading: 'Operator Session & Step-Up Reauth',
      authDesc: 'Page load and GET endpoints are strictly read-only; all mutations require session cookie, RBAC role and X-CSRF-Token.',
      authDisabled: 'operator_auth.enabled is OFF (loopback-safe default). Approval endpoints remain fail-closed until an administrator enables operator authentication.',
      loggedOut: 'Signed out',
      loggedIn: 'Authenticated',
      lblUsername: 'Username',
      lblPassword: 'Password',
      loginBtn: 'Sign in',
      reauthHeading: 'Step-Up Re-Authentication',
      reauthHelp: 'Medium-risk actions (e.g. temporary IP block) require a fresh password re-authentication window.',
      lblReauthPass: 'Current password',
      reauthBtn: 'Re-authenticate (Step-Up)',
      sessionActionsHeading: 'Session Controls',
      sessionActionsHelp: 'Sign out or revoke every active session and pending challenge for this operator.',
      logoutBtn: 'Sign out session',
      revokeAllBtn: 'Revoke all sessions',
      auditSummary: 'Auth Audit Log (admin/approver only)',
      refreshAuditBtn: 'Load auth audit',
      runtimeEyebrow: 'Safety Controls',
      runtimeHeading: 'Kill Switch & Recovery',
      refreshAllBtn: 'Refresh all',
      killSwitchHeading: 'Emergency Stop (Kill Switch)',
      lblKillReason: 'Reason',
      killOnBtn: 'Activate Kill Switch',
      killOffBtn: 'Clear Kill Switch (Step-Up)',
      recoveryHeading: 'Post-Restore Recovery Reconcile',
      lblRecoveryNote: 'Reconcile note',
      reconcileBtn: 'Confirm Reconcile Recovery (Step-Up)',
      plansEyebrow: 'Two-Step Approval Flow',
      plansHeading: 'Remediation Plans',
      refreshPlansBtn: 'Reload plans',
      planDetailEmpty: 'Select a plan above to inspect canonical details, version diff, and perform two-step approval.',
      detailEyebrow: 'Immutable Plan Detail',
      detailTitle: 'Plan Detail',
      step1Title: 'Step 1: Review Plan',
      step1Desc: 'Review issues a one-time challenge in session memory only; zero execution is queued.',
      step1Btn: 'Step 1: Review & Issue Challenge',
      step2Title: 'Step 2: Confirm Execution',
      step2Btn: 'Step 2: Confirm Execution',
      lblPlanReason: 'Reject / Revoke Reason',
      rejectBtn: 'Reject Plan',
      revokeBtn: 'Revoke Plan',
      grantsEyebrow: 'Scoped Read Access',
      grantsHeading: 'Dynamic Tool Grants',
      accessReqHeading: 'Tool Access Requests',
      activeGrantsHeading: 'Committed Grants',
      executionsEyebrow: 'Execution & Audit Ledger',
      executionsHeading: 'Executions, Rollback & Events',
      eventsHeading: 'Remediation Events (Immutable Ledger)',
      viewPlan: 'Inspect',
      noData: 'No records.',
      remediationOffBadge: 'Remediation: OFF (Confirm locked)',
      remediationOnBadge: 'Remediation: ON',
      killSwitchOnBadge: 'KILL SWITCH ACTIVE',
      recoveryReqBadge: 'RECOVERY REQUIRED',
      stepUpFresh: 'Fresh step-up valid until',
      stepUpMissing: 'Step-up reauth missing or expired',
      thAuditTime: 'Time',
      thAuditEvent: 'Event',
      thAuditOperator: 'Operator',
      thAuditOutcome: 'Outcome',
      thAuditReason: 'Reason',
      thPlanId: 'Plan ID',
      thPlanVer: 'Version',
      thPlanTarget: 'Target (Agent / IP)',
      thPlanRisk: 'Risk',
      thPlanStatus: 'Status',
      thPlanExpiry: 'Expires At',
      thPlanAction: 'Action',
      dtPlanId: 'Plan ID',
      dtPlanVer: 'Version',
      dtPlanSha: 'Plan SHA-256',
      dtPlanRisk: 'Risk / Step-Up',
      dtPlanExpiry: 'Expires At (UTC)',
      dtPlanTarget: 'Target & Inventory',
      dtEvidenceFreshness: 'Evidence freshness',
      evidenceRemaining: '{s}s left (limit {max}s from plan creation)',
      evidenceExpiringSoon: 'expiring soon, review and confirm now',
      evidenceStale: 'Stale (limit {max}s): the worker will stop at evidence_stale without dispatching. Re-run the investigation and submit a new plan.',
      evidenceExecutionStale: 'Execution stopped at paused_for_reapproval (evidence_stale); nothing was dispatched. Re-run the investigation, submit the next plan_version and approve it promptly.',
      evidenceClosed: 'No longer awaiting approval (limit {max}s).',
      thReqId: 'Request ID',
      thReqTool: 'Tool',
      thReqScope: 'Scope',
      thReqStatus: 'Status',
      thReqAction: 'Decision',
      thGrantId: 'Grant ID',
      thGrantTool: 'Tool & Kind',
      thGrantUses: 'Uses',
      thGrantStatus: 'Status',
      thGrantExpiry: 'Expires At',
      thGrantAction: 'Action',
      thExecId: 'Execution ID',
      thExecPlan: 'Plan ID',
      thExecStatus: 'Status',
      thExecMode: 'Mode',
      thExecCleanup: 'Cleanup / Rollback',
      thExecAction: 'Controls',
      thEvtTime: 'Time',
      thEvtType: 'Event Type',
      thEvtActor: 'Actor',
      thEvtOutcome: 'Outcome',
      thEvtReason: 'Reason',
      stepUpRequiredNotice: 'Plan requires fresh Web Host Step-Up Reauth before Confirm.',
      stepUpUnsupportedNotice: 'High-risk plan step-up MFA is not supported in MVP (fail-closed).',
      stepUpOkNotice: 'Step-up requirement satisfied for current session.',
      challengeReady: 'One-time challenge held in memory for Step 2.',
      challengeMissing: 'No in-memory challenge for this session. Complete Step 1 (Review) first.',
      diffTitle: 'Version Diff vs Previous Plan',
      noDiff: 'Initial plan version (no preceding version to diff).',
      effectsTitle: 'Expected Effects',
      rollbackTitle: 'Rollback & Cleanup',
      evidenceRefsTitle: 'Authorizing Evidence (Evidence refs)',
      evidenceSnapshotLabel: 'Snapshot SHA-256',
      noEvidenceRefs: 'This plan carries no evidence receipts.',
      missingEvidenceTitle: 'Missing Evidence / Freshness Notices',
      noMissingEvidence: 'Verified evidence snapshot present; no gaps flagged.',
      reapprovalTitle: 'Re-approval Conditions',
      grantApprove: 'Grant',
      grantDeny: 'Deny',
      grantRevoke: 'Revoke Grant',
      reconcileExec: 'Reconcile',
      cleanupExec: 'Run Cleanup',
      loginOk: 'Signed in.',
      reauthOk: 'Step-Up re-authentication succeeded; session and CSRF token rotated.',
      logoutOk: 'Signed out.',
      revokeAllOk: 'Revoked all active sessions and linked challenges.',
      reviewOk: 'Step 1 (Review) completed. One-time challenge received (0 executions queued).',
      confirmOk: 'Step 2 (Confirm) succeeded! Queued 1 execution record.',
      rejectOk: 'Plan rejected.',
      revokeOk: 'Plan revoked.',
      killSwitchOnOk: 'Kill switch ACTIVATED.',
      killSwitchOffOk: 'Kill switch CLEARED.',
      recoveryOk: 'Recovery reconciled.',
      grantDecidedOk: 'Tool access request decision saved.',
      grantRevokedOk: 'Tool grant revoked.',
      execReconciledOk: 'Execution reconciled.',
      execCleanupOk: 'Execution cleanup completed.',
    },
  };

  const state = {
    lang: 'vi',
    authEnabled: false,
    authenticated: false,
    operator: null,
    csrfToken: null,
    reauthWindowSeconds: 300,
    reauthExpiresAt: null,
    reauthSatisfied: false,
    runtime: null,
    remediationEnabled: false,
    executionMode: 'fake_dry_run',
    plans: [],
    selectedPlanId: null,
    selectedPlan: null,
    challenges: Object.create(null), // Ephemeral memory only; never persisted to localStorage/URL
    accessRequests: [],
    grants: [],
    executions: [],
    events: [],
    auditEvents: [],
    evidenceFreshness: null, // { maxAge, deadlineMs, open, stale, executionStale } for the selected plan
    evidenceTimer: null,
  };

  const $ = (id) => document.getElementById(id);
  const t = (key) => (I18N[state.lang] && I18N[state.lang][key]) || I18N.vi[key] || key;

  function el(tag, attrs, textValue) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => {
        if (v !== null && v !== undefined) {
          node.setAttribute(k, String(v));
        }
      });
    }
    if (textValue !== undefined && textValue !== null) {
      node.textContent = String(textValue);
    }
    return node;
  }

  function clearNode(node) {
    if (node) node.replaceChildren();
  }

  function setStatusMessage(msg) {
    const banner = $('approval-banner');
    const errBox = $('approval-error');
    if (errBox) {
      errBox.classList.add('hidden');
      errBox.textContent = '';
    }
    if (!banner) return;
    if (!msg) {
      banner.classList.add('hidden');
      banner.textContent = '';
      return;
    }
    banner.textContent = msg;
    banner.classList.remove('hidden');
  }

  function setErrorMessage(msg) {
    const errBox = $('approval-error');
    const banner = $('approval-banner');
    if (banner) {
      banner.classList.add('hidden');
      banner.textContent = '';
    }
    if (!errBox) return;
    if (!msg) {
      errBox.classList.add('hidden');
      errBox.textContent = '';
      return;
    }
    errBox.textContent = msg;
    errBox.classList.remove('hidden');
    errBox.focus();
  }

  function setButtonBusy(btn, busy) {
    if (!btn) return;
    if (busy) {
      btn.dataset.prevDisabled = btn.disabled ? '1' : '0';
      btn.disabled = true;
      btn.setAttribute('aria-busy', 'true');
    } else {
      btn.removeAttribute('aria-busy');
      if (btn.dataset.prevDisabled !== '1') {
        btn.disabled = false;
      }
      delete btn.dataset.prevDisabled;
    }
  }

  async function apiGet(url) {
    const res = await fetch(url, {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.code = data.code || '';
      err.status = res.status;
      throw err;
    }
    return data;
  }

  async function apiPost(url, payload, { requireCsrf = true } = {}) {
    const headers = { 'Content-Type': 'application/json' };
    if (requireCsrf) {
      if (!state.csrfToken) {
        throw new Error('Missing X-CSRF-Token in active session');
      }
      headers['X-CSRF-Token'] = state.csrfToken;
    }
    const res = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers,
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.code = data.code || '';
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function hasPermission(perm) {
    return Boolean(state.operator && Array.isArray(state.operator.permissions) && state.operator.permissions.includes(perm));
  }

  function applyStaticI18n() {
    document.documentElement.lang = state.lang;
    document.title = t('pageTitle');
    const mapping = [
      ['hdr-subtitle', 'hdrSubtitle'],
      ['nav-dashboard', 'navDashboard'],
      ['nav-security-tests', 'navSecurityTests'],
      ['lbl-lang', 'lblLang'],
      ['lbl-theme', 'lblTheme'],
      ['auth-eyebrow', 'authEyebrow'],
      ['auth-heading', 'authHeading'],
      ['auth-desc', 'authDesc'],
      ['lbl-login-username', 'lblUsername'],
      ['lbl-login-password', 'lblPassword'],
      ['login-submit', 'loginBtn'],
      ['reauth-heading', 'reauthHeading'],
      ['reauth-help', 'reauthHelp'],
      ['lbl-reauth-password', 'lblReauthPass'],
      ['reauth-submit', 'reauthBtn'],
      ['session-actions-heading', 'sessionActionsHeading'],
      ['session-actions-help', 'sessionActionsHelp'],
      ['btn-logout', 'logoutBtn'],
      ['btn-revoke-all', 'revokeAllBtn'],
      ['auth-audit-summary', 'auditSummary'],
      ['btn-refresh-audit', 'refreshAuditBtn'],
      ['runtime-eyebrow', 'runtimeEyebrow'],
      ['runtime-heading', 'runtimeHeading'],
      ['btn-refresh-all', 'refreshAllBtn'],
      ['kill-switch-heading', 'killSwitchHeading'],
      ['lbl-kill-reason', 'lblKillReason'],
      ['btn-kill-switch-on', 'killOnBtn'],
      ['btn-kill-switch-off', 'killOffBtn'],
      ['recovery-heading', 'recoveryHeading'],
      ['lbl-recovery-note', 'lblRecoveryNote'],
      ['btn-reconcile-recovery', 'reconcileBtn'],
      ['plans-eyebrow', 'plansEyebrow'],
      ['plans-heading', 'plansHeading'],
      ['btn-refresh-plans', 'refreshPlansBtn'],
      ['plan-detail-empty', 'planDetailEmpty'],
      ['detail-eyebrow', 'detailEyebrow'],
      ['detail-title', 'detailTitle'],
      ['step-1-title', 'step1Title'],
      ['step-1-desc', 'step1Desc'],
      ['btn-plan-review', 'step1Btn'],
      ['step-2-title', 'step2Title'],
      ['btn-plan-confirm', 'step2Btn'],
      ['lbl-plan-reason', 'lblPlanReason'],
      ['btn-plan-reject', 'rejectBtn'],
      ['btn-plan-revoke', 'revokeBtn'],
      ['grants-eyebrow', 'grantsEyebrow'],
      ['grants-heading', 'grantsHeading'],
      ['access-requests-heading', 'accessReqHeading'],
      ['active-grants-heading', 'activeGrantsHeading'],
      ['executions-eyebrow', 'executionsEyebrow'],
      ['executions-heading', 'executionsHeading'],
      ['events-heading', 'eventsHeading'],
      ['th-audit-time', 'thAuditTime'],
      ['th-audit-event', 'thAuditEvent'],
      ['th-audit-operator', 'thAuditOperator'],
      ['th-audit-outcome', 'thAuditOutcome'],
      ['th-audit-reason', 'thAuditReason'],
      ['th-plan-id', 'thPlanId'],
      ['th-plan-ver', 'thPlanVer'],
      ['th-plan-target', 'thPlanTarget'],
      ['th-plan-risk', 'thPlanRisk'],
      ['th-plan-status', 'thPlanStatus'],
      ['th-plan-expiry', 'thPlanExpiry'],
      ['th-plan-action', 'thPlanAction'],
      ['dt-plan-id', 'dtPlanId'],
      ['dt-plan-ver', 'dtPlanVer'],
      ['dt-plan-sha', 'dtPlanSha'],
      ['dt-plan-risk', 'dtPlanRisk'],
      ['dt-plan-expiry', 'dtPlanExpiry'],
      ['dt-plan-target', 'dtPlanTarget'],
      ['dt-evidence-freshness', 'dtEvidenceFreshness'],
      ['th-req-id', 'thReqId'],
      ['th-req-tool', 'thReqTool'],
      ['th-req-scope', 'thReqScope'],
      ['th-req-status', 'thReqStatus'],
      ['th-req-action', 'thReqAction'],
      ['th-grant-id', 'thGrantId'],
      ['th-grant-tool', 'thGrantTool'],
      ['th-grant-uses', 'thGrantUses'],
      ['th-grant-status', 'thGrantStatus'],
      ['th-grant-expiry', 'thGrantExpiry'],
      ['th-grant-action', 'thGrantAction'],
      ['th-exec-id', 'thExecId'],
      ['th-exec-plan', 'thExecPlan'],
      ['th-exec-status', 'thExecStatus'],
      ['th-exec-mode', 'thExecMode'],
      ['th-exec-cleanup', 'thExecCleanup'],
      ['th-exec-action', 'thExecAction'],
      ['th-evt-time', 'thEvtTime'],
      ['th-evt-type', 'thEvtType'],
      ['th-evt-actor', 'thEvtActor'],
      ['th-evt-outcome', 'thEvtOutcome'],
      ['th-evt-reason', 'thEvtReason'],
    ];
    mapping.forEach(([id, key]) => {
      const node = $(id);
      if (node) node.textContent = t(key);
    });
    const themeSel = $('approval-theme');
    if (themeSel && themeSel.options.length >= 2) {
      themeSel.options[0].textContent = t('themeDark');
      themeSel.options[1].textContent = t('themeLight');
    }
  }

  function renderAuthSection() {
    const disabledNotice = $('auth-disabled-notice');
    const loginForm = $('login-form');
    const sessionPanel = $('session-panel');
    const workspace = $('authenticated-workspace');
    const badge = $('auth-state-badge');

    if (!state.authEnabled) {
      badge.textContent = 'auth_disabled';
      disabledNotice.textContent = t('authDisabled');
      disabledNotice.classList.remove('hidden');
      loginForm.classList.add('hidden');
      sessionPanel.classList.add('hidden');
      workspace.classList.add('hidden');
      return;
    }

    disabledNotice.classList.add('hidden');
    if (!state.authenticated || !state.operator) {
      badge.textContent = t('loggedOut');
      loginForm.classList.remove('hidden');
      sessionPanel.classList.add('hidden');
      workspace.classList.add('hidden');
      return;
    }

    badge.textContent = `${t('loggedIn')}: ${state.operator.username} (${state.operator.role})`;
    loginForm.classList.add('hidden');
    sessionPanel.classList.remove('hidden');
    workspace.classList.remove('hidden');

    const meta = $('session-meta');
    clearNode(meta);
    let stepUpText = t('stepUpMissing');
    if (state.operator.reauth_at) {
      let expIso = state.reauthExpiresAt;
      if (!expIso) {
        const reauthMs = Date.parse(state.operator.reauth_at);
        if (!Number.isNaN(reauthMs)) {
          expIso = new Date(reauthMs + (state.reauthWindowSeconds || 300) * 1000).toISOString();
        }
      }
      const expMs = expIso ? Date.parse(expIso) : NaN;
      const isFresh = Boolean(state.reauthSatisfied) && (Number.isNaN(expMs) || expMs > Date.now());
      if (isFresh && expIso) {
        stepUpText = `${t('stepUpFresh')}: ${expIso}`;
      } else if (expIso) {
        stepUpText = `${t('stepUpMissing')} (${expIso})`;
      }
    }
    const pairs = [
      ['Operator ID', state.operator.operator_id],
      ['Username / Role', `${state.operator.username} · ${state.operator.role} (v${state.operator.role_version})`],
      ['Session Expires', state.operator.expires_at],
      ['Step-Up Reauth', stepUpText],
      ['Permissions', (state.operator.permissions || []).join(', ')],
    ];
    pairs.forEach(([k, v]) => {
      meta.appendChild(el('dt', null, k));
      meta.appendChild(el('dd', null, v));
    });

    $('auth-audit-details').classList.toggle('hidden', !hasPermission('admin_settings'));
  }

  function renderRuntimeSection() {
    const badge = $('runtime-badge');
    const summary = $('runtime-summary');
    clearNode(summary);

    if (!state.authenticated) {
      badge.textContent = state.authEnabled ? t('loggedOut') : 'auth_disabled';
      return;
    }

    const rt = state.runtime || {};
    if (rt.kill_switch_active) {
      badge.textContent = t('killSwitchOnBadge');
    } else if (rt.recovery_required) {
      badge.textContent = t('recoveryReqBadge');
    } else {
      badge.textContent = state.remediationEnabled ? `${t('remediationOnBadge')} (${state.executionMode})` : t('remediationOffBadge');
    }

    const rows = [
      ['remediation.enabled', String(Boolean(state.remediationEnabled))],
      ['kill_switch_active', `${Boolean(rt.kill_switch_active)}${rt.kill_switch_reason ? ` (${rt.kill_switch_reason})` : ''}`],
      ['recovery_required', `${Boolean(rt.recovery_required)}${rt.recovery_reason ? ` (${rt.recovery_reason})` : ''}`],
      ['max_observed_utc', rt.max_observed_utc || '-'],
    ];
    rows.forEach(([k, v]) => {
      summary.appendChild(el('dt', null, k));
      summary.appendChild(el('dd', null, v));
    });

    $('btn-kill-switch-on').disabled = !hasPermission('emergency_stop') || Boolean(rt.kill_switch_active);
    $('btn-kill-switch-off').disabled = !hasPermission('emergency_stop') || !rt.kill_switch_active;
    $('btn-reconcile-recovery').disabled = !hasPermission('admin_settings') || !rt.recovery_required;
  }

  function renderPlansList() {
    const tbody = $('plans-table-body');
    clearNode(tbody);
    if (!state.plans.length) {
      const tr = el('tr');
      const td = el('td', { colspan: '7' }, t('noData'));
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    state.plans.forEach((plan) => {
      const tr = el('tr');
      tr.appendChild(el('td', { class: 'mono-code' }, plan.plan_id));
      tr.appendChild(el('td', null, `v${plan.plan_version}`));
      tr.appendChild(el('td', null, `${plan.target_agent_id} (${plan.target_ip}, ${plan.inventory_revision})`));
      tr.appendChild(el('td', null, `${plan.risk_level}${plan.requires_step_up ? ' · step-up' : ''}`));
      tr.appendChild(el('td', null, plan.status));
      tr.appendChild(el('td', null, plan.expires_at));
      const actionTd = el('td');
      const btn = el('button', { type: 'button', class: 'secondary' }, t('viewPlan'));
      btn.addEventListener('click', () => loadPlanDetail(plan.plan_id));
      actionTd.appendChild(btn);
      tr.appendChild(actionTd);
      tbody.appendChild(tr);
    });
  }

  function renderSubpanelList(container, titleText, items) {
    clearNode(container);
    container.appendChild(el('h4', null, titleText));
    if (!items || !items.length) {
      container.appendChild(el('p', { class: 'muted' }, t('noData')));
      return;
    }
    const ul = el('ul');
    items.forEach((txt) => ul.appendChild(el('li', null, txt)));
    container.appendChild(ul);
  }

  function stopEvidenceCountdown() {
    if (state.evidenceTimer !== null) {
      window.clearInterval(state.evidenceTimer);
      state.evidenceTimer = null;
    }
  }

  // Mirrors the worker preflight (#47): dispatch is refused once evidence is
  // older than max_age_seconds. The server sends remaining_seconds at fetch
  // time; the countdown uses the local monotonic clock from there.
  function startEvidenceCountdown(plan) {
    stopEvidenceCountdown();
    const fresh = plan.evidence_freshness;
    const cleanup = plan.rollback && plan.rollback.execution_cleanup;
    if (!fresh) {
      state.evidenceFreshness = null;
    } else {
      state.evidenceFreshness = {
        maxAge: fresh.max_age_seconds,
        deadlineMs: performance.now() + Math.max(0, fresh.remaining_seconds) * 1000,
        open: plan.status === 'awaiting_review' || plan.status === 'awaiting_confirmation',
        stale: Boolean(fresh.stale),
        executionStale: Boolean(
          cleanup && cleanup.status === 'paused_for_reapproval' && cleanup.error_code === 'evidence_stale',
        ),
      };
    }
    renderEvidenceFreshness();
    const info = state.evidenceFreshness;
    if (info && info.open && !info.stale) {
      state.evidenceTimer = window.setInterval(renderEvidenceFreshness, 1000);
    }
  }

  function renderEvidenceFreshness() {
    const dd = $('detail-evidence-freshness');
    if (!dd) return;
    dd.classList.remove('evidence-warning', 'evidence-stale');
    const info = state.evidenceFreshness;
    if (!info) {
      dd.textContent = '-';
      return;
    }
    const fill = (key, remaining) => t(key).replace('{s}', String(remaining)).replace('{max}', String(info.maxAge));
    if (info.executionStale) {
      dd.textContent = t('evidenceExecutionStale');
      dd.classList.add('evidence-stale');
      stopEvidenceCountdown();
      return;
    }
    if (!info.open) {
      dd.textContent = fill('evidenceClosed', 0);
      stopEvidenceCountdown();
      return;
    }
    const remaining = Math.max(0, Math.ceil((info.deadlineMs - performance.now()) / 1000));
    if (info.stale || remaining <= 0) {
      dd.textContent = fill('evidenceStale', 0);
      dd.classList.add('evidence-stale');
      stopEvidenceCountdown();
      return;
    }
    const warnAt = Math.max(10, Math.round(info.maxAge * 0.25));
    if (remaining <= warnAt) {
      dd.textContent = `${fill('evidenceRemaining', remaining)} — ${t('evidenceExpiringSoon')}`;
      dd.classList.add('evidence-warning');
    } else {
      dd.textContent = fill('evidenceRemaining', remaining);
    }
  }

  function renderPlanDetail() {
    const emptyMsg = $('plan-detail-empty');
    const panel = $('plan-detail-panel');
    const plan = state.selectedPlan;

    if (!plan) {
      stopEvidenceCountdown();
      state.evidenceFreshness = null;
      emptyMsg.classList.remove('hidden');
      panel.classList.add('hidden');
      return;
    }

    emptyMsg.classList.add('hidden');
    panel.classList.remove('hidden');

    $('detail-plan-id').textContent = plan.plan_id;
    $('detail-plan-version').textContent = `v${plan.plan_version}`;
    $('detail-plan-sha256').textContent = plan.plan_sha256;
    $('detail-status').textContent = plan.status;
    $('detail-risk').textContent = `${plan.risk_level} (effective: ${plan.step_up_policy?.effective_risk || plan.risk_level}, step-up: ${plan.requires_step_up ? 'yes' : 'no'})`;
    $('detail-expiry').textContent = plan.expires_at;
    const target = plan.canonical_payload?.target || {};
    $('detail-target').textContent = `${target.agent_id || plan.target_agent_id} · ${target.hostname || '-'} · ${target.ip_address || plan.target_ip} · ${target.inventory_revision || plan.inventory_revision}`;
    startEvidenceCountdown(plan);

    // Presentation (VI/EN)
    const presBox = $('detail-presentation');
    clearNode(presBox);
    const pres = (plan.presentation && plan.presentation[state.lang]) || (plan.presentation && plan.presentation.vi) || {};
    presBox.appendChild(el('h4', null, pres.title || 'Summary'));
    if (pres.target_summary) presBox.appendChild(el('p', null, pres.target_summary));
    if (Array.isArray(pres.steps) && pres.steps.length) {
      const ul = el('ul');
      pres.steps.forEach((s) => ul.appendChild(el('li', null, s)));
      presBox.appendChild(ul);
    }
    if (pres.execution_mode_notice) presBox.appendChild(el('p', { class: 'muted' }, pres.execution_mode_notice));

    // Version Diff
    const diffBox = $('detail-version-diff');
    clearNode(diffBox);
    diffBox.appendChild(el('h4', null, t('diffTitle')));
    const diff = plan.version_diff;
    if (!diff) {
      diffBox.appendChild(el('p', { class: 'muted' }, t('noDiff')));
    } else {
      diffBox.appendChild(el(
        'p',
        null,
        `v${diff.previous_plan_version} (${diff.previous_plan_id}, ${diff.previous_status}) → v${plan.plan_version}`,
      ));
      const ul = el('ul', { class: 'approval-diff-list' });
      (diff.changes || []).forEach((chg) => {
        ul.appendChild(el(
          'li',
          null,
          `${chg.field}: ${JSON.stringify(chg.previous)} → ${JSON.stringify(chg.current)}`,
        ));
      });
      diffBox.appendChild(ul);
    }

    // Effects
    const effectLines = (plan.effects || []).map(
      (ef) => `#${ef.step_index} ${ef.action_id} (${JSON.stringify(ef.parameters)}) — ${ef.expected_effect || ef.script_name}`,
    );
    renderSubpanelList($('detail-effects'), t('effectsTitle'), effectLines);

    // Rollback & Cleanup
    const rb = plan.rollback || {};
    const rbLines = (rb.steps || []).map(
      (st) => `#${st.step_index} ${st.action_id} → rollback: ${st.rollback?.action_id || '-'} (auto_ttl=${Boolean(st.rollback?.automatic_on_ttl)})`,
    );
    if (rb.execution_cleanup) {
      rbLines.push(
        `Execution ${rb.execution_cleanup.execution_id}: status=${rb.execution_cleanup.status}, cleanup=${rb.execution_cleanup.cleanup_status}, owner=${rb.execution_cleanup.cleanup_owner || '-'}`,
      );
    }
    renderSubpanelList($('detail-rollback'), t('rollbackTitle'), rbLines);

    // Evidence refs (#65 L14): snapshot + receipts that authorize this plan
    const evidence = plan.evidence || {};
    const evBox = $('detail-evidence-refs');
    clearNode(evBox);
    evBox.appendChild(el('h4', null, t('evidenceRefsTitle')));
    evBox.appendChild(el('p', null, `${t('evidenceSnapshotLabel')}: ${evidence.snapshot_sha256 || '-'}`));
    const evRefs = Array.isArray(evidence.refs) ? evidence.refs : [];
    if (!evRefs.length) {
      evBox.appendChild(el('p', { class: 'muted' }, t('noEvidenceRefs')));
    } else {
      const evList = el('ul');
      evRefs.forEach((ref) => evList.appendChild(el(
        'li',
        null,
        `${ref.receipt_id} · ${ref.tool_id}@${ref.tool_version || '-'} · sha256 ${String(ref.receipt_sha256 || '').slice(0, 16)}…`,
      )));
      evBox.appendChild(evList);
    }

    // Missing evidence
    const missLines = (plan.missing_evidence || []).map((m) => m[state.lang] || m.vi || m.code);
    const missBox = $('detail-missing-evidence');
    if (!missLines.length) {
      clearNode(missBox);
      missBox.appendChild(el('h4', null, t('missingEvidenceTitle')));
      missBox.appendChild(el('p', { class: 'muted' }, t('noMissingEvidence')));
    } else {
      renderSubpanelList(missBox, t('missingEvidenceTitle'), missLines);
    }

    // Reapproval conditions
    const conds = (plan.reapproval_conditions && plan.reapproval_conditions[state.lang]) || [];
    renderSubpanelList($('detail-reapproval-conditions'), t('reapprovalTitle'), conds);

    // Two-step controls strictly reflect server policy & in-memory challenge
    const allowed = plan.allowed_actions || {};
    const policy = plan.step_up_policy || {};
    const memChg = state.challenges[plan.plan_id];
    const hasMatchingMemChg = Boolean(memChg && memChg.plan_sha256 === plan.plan_sha256);

    const policyNote = $('step-2-policy-note');
    if (!policy.supported) {
      policyNote.textContent = t('stepUpUnsupportedNotice');
    } else if (policy.requires_step_up && !policy.reauth_satisfied) {
      policyNote.textContent = t('stepUpRequiredNotice');
    } else {
      policyNote.textContent = t('stepUpOkNotice');
    }

    $('step-2-challenge-note').textContent = hasMatchingMemChg
      ? `${t('challengeReady')} (${memChg.challenge_id || 'mem'})`
      : t('challengeMissing');

    $('btn-plan-review').disabled = !allowed.can_review;
    $('btn-plan-confirm').disabled = !(
      allowed.can_confirm
      && hasMatchingMemChg
      && policy.supported
      && (!policy.requires_step_up || policy.reauth_satisfied)
    );
    $('btn-plan-reject').disabled = !allowed.can_reject;
    $('btn-plan-revoke').disabled = !allowed.can_revoke;
  }

  function renderGrantsSection() {
    const reqBody = $('access-requests-body');
    const grantBody = $('tool-grants-body');
    clearNode(reqBody);
    clearNode(grantBody);

    const canGrant = hasPermission('grant_tool');
    const canRevoke = hasPermission('revoke');

    if (!state.accessRequests.length) {
      const tr = el('tr');
      tr.appendChild(el('td', { colspan: '5' }, t('noData')));
      reqBody.appendChild(tr);
    } else {
      state.accessRequests.forEach((req) => {
        const tr = el('tr');
        tr.appendChild(el('td', { class: 'mono-code' }, req.access_request_id));
        tr.appendChild(el('td', null, `${req.tool_id} (${req.kind})`));
        tr.appendChild(el('td', null, JSON.stringify(req.scope || {})));
        tr.appendChild(el('td', null, req.status));
        const actTd = el('td');
        if (req.status === 'pending' && canGrant) {
          const approveBtn = el('button', { type: 'button' }, t('grantApprove'));
          approveBtn.addEventListener('click', () => decideAccessRequest(req.access_request_id, 'grant', approveBtn));
          const denyBtn = el('button', { type: 'button', class: 'secondary' }, t('grantDeny'));
          denyBtn.addEventListener('click', () => decideAccessRequest(req.access_request_id, 'deny', denyBtn));
          actTd.appendChild(approveBtn);
          actTd.appendChild(denyBtn);
        } else {
          actTd.textContent = req.decided_by || '-';
        }
        tr.appendChild(actTd);
        reqBody.appendChild(tr);
      });
    }

    if (!state.grants.length) {
      const tr = el('tr');
      tr.appendChild(el('td', { colspan: '6' }, t('noData')));
      grantBody.appendChild(tr);
    } else {
      state.grants.forEach((g) => {
        const tr = el('tr');
        tr.appendChild(el('td', { class: 'mono-code' }, g.grant_id));
        tr.appendChild(el('td', null, `${g.tool_id} (${g.kind})`));
        tr.appendChild(el('td', null, `${g.uses_consumed}/${g.max_uses}`));
        tr.appendChild(el('td', null, g.status));
        tr.appendChild(el('td', null, g.expires_at));
        const actTd = el('td');
        if (g.status === 'active' && canRevoke) {
          const revBtn = el('button', { type: 'button', class: 'danger' }, t('grantRevoke'));
          revBtn.addEventListener('click', () => revokeToolGrant(g.grant_id, revBtn));
          actTd.appendChild(revBtn);
        } else {
          actTd.textContent = g.revoke_reason || '-';
        }
        tr.appendChild(actTd);
        grantBody.appendChild(tr);
      });
    }
  }

  function renderExecutionsAndEvents() {
    const execBody = $('executions-body');
    const evtBody = $('events-body');
    clearNode(execBody);
    clearNode(evtBody);

    if (!state.executions.length) {
      const tr = el('tr');
      tr.appendChild(el('td', { colspan: '6' }, t('noData')));
      execBody.appendChild(tr);
    } else {
      state.executions.forEach((ex) => {
        const tr = el('tr');
        tr.appendChild(el('td', { class: 'mono-code' }, ex.execution_id));
        tr.appendChild(el('td', { class: 'mono-code' }, ex.plan_id));
        tr.appendChild(el('td', null, ex.error_code ? `${ex.status} (${ex.error_code})` : ex.status));
        tr.appendChild(el('td', null, `${ex.execution_mode} · #${ex.attempt_count}`));
        tr.appendChild(el('td', null, `${ex.cleanup_status} (${ex.cleanup_owner || '-'})`));
        const actTd = el('td');
        if (ex.status === 'uncertain' && hasPermission('admin_settings')) {
          const recBtn = el('button', { type: 'button', class: 'secondary' }, t('reconcileExec'));
          recBtn.addEventListener('click', () => reconcileExecution(ex.execution_id, recBtn));
          actTd.appendChild(recBtn);
        } else if (ex.status === 'succeeded' && ex.cleanup_required && ex.cleanup_status === 'pending' && hasPermission('revoke')) {
          const clnBtn = el('button', { type: 'button', class: 'secondary' }, t('cleanupExec'));
          clnBtn.addEventListener('click', () => cleanupExecution(ex.execution_id, clnBtn));
          actTd.appendChild(clnBtn);
        } else {
          actTd.textContent = ex.finished_at || ex.deadline_at || '-';
        }
        tr.appendChild(actTd);
        execBody.appendChild(tr);
      });
    }

    if (!state.events.length) {
      const tr = el('tr');
      tr.appendChild(el('td', { colspan: '5' }, t('noData')));
      evtBody.appendChild(tr);
    } else {
      state.events.forEach((ev) => {
        const tr = el('tr');
        tr.appendChild(el('td', null, ev.created_at));
        tr.appendChild(el('td', null, ev.event_type));
        tr.appendChild(el('td', null, ev.actor_id || '-'));
        tr.appendChild(el('td', null, ev.outcome));
        tr.appendChild(el('td', null, ev.reason || '-'));
        evtBody.appendChild(tr);
      });
    }
  }

  function renderAuthAudit() {
    const tbody = $('auth-audit-body');
    clearNode(tbody);
    if (!state.auditEvents.length) {
      const tr = el('tr');
      tr.appendChild(el('td', { colspan: '5' }, t('noData')));
      tbody.appendChild(tr);
      return;
    }
    state.auditEvents.forEach((ev) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, ev.created_at));
      tr.appendChild(el('td', null, ev.event_type));
      tr.appendChild(el('td', null, ev.operator_id || '-'));
      tr.appendChild(el('td', null, ev.outcome));
      tr.appendChild(el('td', null, ev.reason || '-'));
      tbody.appendChild(tr);
    });
  }

  async function refreshAll() {
    const authStatus = await apiGet('/api/auth/status');
    state.authEnabled = Boolean(authStatus.enabled);
    state.authenticated = Boolean(authStatus.authenticated);
    state.operator = authStatus.operator || null;
    state.csrfToken = authStatus.csrf_token || null;
    state.reauthWindowSeconds = Number(authStatus.reauth_window_seconds || 300);
    state.reauthExpiresAt = authStatus.reauth_expires_at || null;
    state.reauthSatisfied = Boolean(authStatus.reauth_satisfied);

    if (!state.authEnabled || !state.authenticated) {
      state.plans = [];
      state.selectedPlan = null;
      state.accessRequests = [];
      state.grants = [];
      state.executions = [];
      state.events = [];
      state.reauthExpiresAt = null;
      state.reauthSatisfied = false;
      state.challenges = Object.create(null);
      renderAuthSection();
      renderRuntimeSection();
      return;
    }

    const [st, pls, gr, ex, ev] = await Promise.all([
      apiGet('/api/remediation/status'),
      apiGet('/api/remediation/plans'),
      apiGet('/api/remediation/grants'),
      apiGet('/api/remediation/executions'),
      apiGet('/api/remediation/events'),
    ]);
    state.remediationEnabled = Boolean(st.remediation_enabled);
    state.executionMode = st.mode || 'fake_dry_run';
    state.runtime = st.runtime || {};
    state.plans = pls.plans || [];
    state.accessRequests = gr.access_requests || [];
    state.grants = gr.grants || [];
    state.executions = ex.executions || [];
    state.events = ev.events || [];

    if (state.selectedPlanId) {
      try {
        const det = await apiGet(`/api/remediation/plans/${encodeURIComponent(state.selectedPlanId)}`);
        state.selectedPlan = det.plan || null;
      } catch (_err) {
        state.selectedPlan = null;
      }
    }

    renderAuthSection();
    renderRuntimeSection();
    renderPlansList();
    renderPlanDetail();
    renderGrantsSection();
    renderExecutionsAndEvents();
  }

  async function loadPlanDetail(planId) {
    try {
      state.selectedPlanId = planId;
      const det = await apiGet(`/api/remediation/plans/${encodeURIComponent(planId)}`);
      state.selectedPlan = det.plan || null;
      renderPlanDetail();
      setStatusMessage('');
    } catch (err) {
      setErrorMessage(err.message);
    }
  }

  async function decideAccessRequest(accessRequestId, decision, btn) {
    setButtonBusy(btn, true);
    try {
      await apiPost(`/api/remediation/grants/${encodeURIComponent(accessRequestId)}/decide`, {
        decision,
        max_uses: 1,
        ttl_seconds: 300,
      });
      await refreshAll();
      setStatusMessage(t('grantDecidedOk'));
    } catch (err) {
      setErrorMessage(err.message);
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function revokeToolGrant(grantId, btn) {
    setButtonBusy(btn, true);
    try {
      await apiPost(`/api/remediation/grants/${encodeURIComponent(grantId)}/revoke`, {
        reason: 'operator_revoked',
      });
      await refreshAll();
      setStatusMessage(t('grantRevokedOk'));
    } catch (err) {
      setErrorMessage(err.message);
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function reconcileExecution(executionId, btn) {
    setButtonBusy(btn, true);
    try {
      await apiPost(`/api/remediation/executions/${encodeURIComponent(executionId)}/reconcile`, { force: true });
      await refreshAll();
      setStatusMessage(t('execReconciledOk'));
    } catch (err) {
      setErrorMessage(err.message);
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function cleanupExecution(executionId, btn) {
    setButtonBusy(btn, true);
    try {
      await apiPost(`/api/remediation/executions/${encodeURIComponent(executionId)}/cleanup`, {});
      await refreshAll();
      setStatusMessage(t('execCleanupOk'));
    } catch (err) {
      setErrorMessage(err.message);
    } finally {
      setButtonBusy(btn, false);
    }
  }

  function bindHandlers() {
    $('approval-lang').addEventListener('change', (ev) => {
      state.lang = ev.target.value === 'en' ? 'en' : 'vi';
      try { localStorage.setItem(LANG_STORAGE_KEY, state.lang); } catch (_e) {}
      applyStaticI18n();
      renderAuthSection();
      renderRuntimeSection();
      renderPlansList();
      renderPlanDetail();
      renderGrantsSection();
      renderExecutionsAndEvents();
    });

    $('approval-theme').addEventListener('change', (ev) => {
      const theme = ev.target.value === 'light' ? 'light' : 'dark';
      document.documentElement.dataset.theme = theme;
      try { localStorage.setItem(THEME_STORAGE_KEY, theme); } catch (_e) {}
    });

    $('login-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const btn = $('login-submit');
      setButtonBusy(btn, true);
      try {
        const res = await apiPost('/api/auth/login', {
          username: $('login-username').value.trim(),
          password: $('login-password').value,
        }, { requireCsrf: false });
        $('login-password').value = '';
        state.csrfToken = res.csrf_token || null;
        state.challenges = Object.create(null);
        await refreshAll();
        setStatusMessage(t('loginOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('reauth-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const btn = $('reauth-submit');
      setButtonBusy(btn, true);
      try {
        const res = await apiPost('/api/auth/reauth', { password: $('reauth-password').value });
        $('reauth-password').value = '';
        state.csrfToken = res.csrf_token || null;
        await refreshAll();
        setStatusMessage(t('reauthOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-logout').addEventListener('click', async () => {
      const btn = $('btn-logout');
      setButtonBusy(btn, true);
      try {
        await apiPost('/api/auth/logout', {});
        state.challenges = Object.create(null);
        state.selectedPlanId = null;
        await refreshAll();
        setStatusMessage(t('logoutOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-revoke-all').addEventListener('click', async () => {
      const btn = $('btn-revoke-all');
      setButtonBusy(btn, true);
      try {
        await apiPost('/api/auth/revoke-all', { confirm: true });
        state.challenges = Object.create(null);
        state.selectedPlanId = null;
        await refreshAll();
        setStatusMessage(t('revokeAllOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-refresh-audit').addEventListener('click', async () => {
      const btn = $('btn-refresh-audit');
      setButtonBusy(btn, true);
      try {
        const data = await apiGet('/api/auth/audit?limit=50');
        state.auditEvents = data.events || [];
        renderAuthAudit();
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-refresh-all').addEventListener('click', async () => {
      const btn = $('btn-refresh-all');
      setButtonBusy(btn, true);
      try { await refreshAll(); } catch (err) { setErrorMessage(err.message); } finally { setButtonBusy(btn, false); }
    });

    $('btn-refresh-plans').addEventListener('click', async () => {
      const btn = $('btn-refresh-plans');
      setButtonBusy(btn, true);
      try { await refreshAll(); } catch (err) { setErrorMessage(err.message); } finally { setButtonBusy(btn, false); }
    });

    $('btn-kill-switch-on').addEventListener('click', async () => {
      const btn = $('btn-kill-switch-on');
      setButtonBusy(btn, true);
      try {
        await apiPost('/api/remediation/kill-switch', {
          active: true,
          reason: $('kill-switch-reason').value.trim() || 'emergency_stop',
        });
        await refreshAll();
        setStatusMessage(t('killSwitchOnOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-kill-switch-off').addEventListener('click', async () => {
      const btn = $('btn-kill-switch-off');
      setButtonBusy(btn, true);
      try {
        await apiPost('/api/remediation/kill-switch', {
          active: false,
          reason: $('kill-switch-reason').value.trim() || 'operator_cleared',
        });
        await refreshAll();
        setStatusMessage(t('killSwitchOffOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-reconcile-recovery').addEventListener('click', async () => {
      const btn = $('btn-reconcile-recovery');
      setButtonBusy(btn, true);
      try {
        await apiPost('/api/remediation/recovery/reconcile', {
          note: $('recovery-note').value.trim() || 'reconciled',
        });
        await refreshAll();
        setStatusMessage(t('recoveryOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-plan-review').addEventListener('click', async () => {
      if (!state.selectedPlan) return;
      const btn = $('btn-plan-review');
      setButtonBusy(btn, true);
      try {
        const res = await apiPost(`/api/remediation/plans/${encodeURIComponent(state.selectedPlan.plan_id)}/review`, {});
        state.challenges[state.selectedPlan.plan_id] = {
          challenge_id: res.challenge_id,
          challenge_token: res.challenge_token,
          plan_sha256: res.plan_sha256,
          expires_at: res.challenge_expires_at,
        };
        await refreshAll();
        setStatusMessage(t('reviewOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-plan-confirm').addEventListener('click', async () => {
      const plan = state.selectedPlan;
      if (!plan) return;
      const memChg = state.challenges[plan.plan_id];
      if (!memChg || memChg.plan_sha256 !== plan.plan_sha256) {
        setErrorMessage(t('challengeMissing'));
        return;
      }
      const btn = $('btn-plan-confirm');
      setButtonBusy(btn, true);
      try {
        await apiPost(`/api/remediation/plans/${encodeURIComponent(plan.plan_id)}/confirm`, {
          expected_plan_sha256: plan.plan_sha256,
          challenge_token: memChg.challenge_token,
        });
        delete state.challenges[plan.plan_id];
        await refreshAll();
        setStatusMessage(t('confirmOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-plan-reject').addEventListener('click', async () => {
      const plan = state.selectedPlan;
      if (!plan) return;
      const btn = $('btn-plan-reject');
      setButtonBusy(btn, true);
      try {
        await apiPost(`/api/remediation/plans/${encodeURIComponent(plan.plan_id)}/reject`, {
          reason: $('plan-action-reason').value.trim() || 'operator_rejected',
        });
        delete state.challenges[plan.plan_id];
        await refreshAll();
        setStatusMessage(t('rejectOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });

    $('btn-plan-revoke').addEventListener('click', async () => {
      const plan = state.selectedPlan;
      if (!plan) return;
      const btn = $('btn-plan-revoke');
      setButtonBusy(btn, true);
      try {
        await apiPost(`/api/remediation/plans/${encodeURIComponent(plan.plan_id)}/revoke`, {
          reason: $('plan-action-reason').value.trim() || 'operator_revoked',
        });
        delete state.challenges[plan.plan_id];
        await refreshAll();
        setStatusMessage(t('revokeOk'));
      } catch (err) {
        setErrorMessage(err.message);
      } finally {
        setButtonBusy(btn, false);
      }
    });
  }

  function init() {
    try {
      const savedLang = localStorage.getItem(LANG_STORAGE_KEY);
      if (savedLang === 'en' || savedLang === 'vi') state.lang = savedLang;
      const savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
      if (savedTheme === 'light' || savedTheme === 'dark') {
        document.documentElement.dataset.theme = savedTheme;
        $('approval-theme').value = savedTheme;
      }
    } catch (_e) {}
    $('approval-lang').value = state.lang;
    applyStaticI18n();
    bindHandlers();
    refreshAll().catch((err) => setErrorMessage(err.message));
  }

  document.addEventListener('DOMContentLoaded', init);
})();
