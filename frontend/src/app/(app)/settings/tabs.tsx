"use client";

import { useState, type FormEvent } from "react";
import { Badge, SeverityBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardBody, CardHeader, DescriptionList } from "@/components/ui/Card";
import { DataTable, Pagination, type Column } from "@/components/ui/DataTable";
import { Select, TextField } from "@/components/ui/Form";
import { InlineCode } from "@/components/ui/InlineCode";
import { Modal } from "@/components/ui/Modal";
import { EmptyState, ErrorState, errorMessage, InlineAlert, LoadingSkeleton } from "@/components/ui/States";
import { endpoints } from "@/lib/endpoints";
import { MIN_MEMBER_PASSWORD_LENGTH, validateNewMember } from "@/lib/findingWorkflow";
import { categoryLabel, formatDateTime, formatRelativeDays, humanize, roleLabel } from "@/lib/format";
import { ROLES, type AuditEventOut, type MemberOut, type Role } from "@/lib/types";
import { useSession } from "@/lib/session";
import { useApi } from "@/lib/useApi";

export function ProfileTab() {
  const { me } = useSession();
  return (
    <Card className="max-w-2xl" aria-labelledby="profile-heading">
      <CardHeader id="profile-heading" title="Your profile" />
      <CardBody>
        <DescriptionList
          items={[
            { label: "Name", value: me.full_name },
            { label: "Email", value: me.email },
            { label: "Role", value: <Badge tone="accent">{roleLabel(me.role)}</Badge> },
            { label: "Organisation", value: me.tenant.name },
            { label: "Tenant slug", value: <span className="font-mono text-xs">{me.tenant.slug}</span> },
            {
              label: "Session expires",
              value: (
                <span className="tabular">
                  {formatDateTime(me.session_expires_at)} <span className="text-slate-500">(at the latest; idle sessions end sooner)</span>
                </span>
              ),
            },
          ]}
        />
        <p className="mt-4 text-xs text-slate-500">
          Viewers can read everything in the organisation. Security analysts can also change finding status and add notes. Administrators can also run demo
          assessments, manage members and read the audit log.
        </p>
      </CardBody>
    </Card>
  );
}

export function RulesTab() {
  const { data, error, loading, reload } = useApi("rules", (signal) => endpoints.rules(signal));
  if (error) return <ErrorState error={error} onRetry={reload} />;
  if (!data || loading) return <LoadingSkeleton rows={8} label="Loading rules" />;
  if (data.length === 0) return <EmptyState title="No detection rules" />;
  return (
    <div className="space-y-4">
      {data.map((r) => (
        <Card key={r.rule_id} as="article" aria-labelledby={`rule-${r.rule_id}`}>
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 px-5 py-4">
            <div className="min-w-0">
              <p className="font-mono text-xs text-slate-500">
                {r.rule_id} · v{r.version}
              </p>
              <h2 id={`rule-${r.rule_id}`} className="text-sm font-semibold text-slate-900">
                {r.name}
              </h2>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge>{categoryLabel(r.category)}</Badge>
              <span className="text-xs text-slate-500">Default</span>
              <SeverityBadge severity={r.default_severity} />
              {r.enabled ? <Badge tone="success">Enabled</Badge> : <Badge tone="outline">Disabled</Badge>}
            </div>
          </div>
          <CardBody className="space-y-3 text-sm">
            <p className="text-slate-800">
              <InlineCode text={r.description} />
            </p>
            <p className="text-slate-600">
              <span className="font-medium text-slate-700">Rationale: </span>
              <InlineCode text={r.rationale} />
            </p>
            {Object.keys(r.parameters).length > 0 ? (
              <div>
                <p className="mb-1 text-xs font-semibold tracking-wide text-slate-500 uppercase">Parameters</p>
                <ul className="flex flex-wrap gap-2">
                  {Object.entries(r.parameters).map(([k, v]) => (
                    <li key={k} className="rounded-md border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-xs text-slate-800">
                      {k} = {Array.isArray(v) ? v.map(String).join(", ") : typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </CardBody>
        </Card>
      ))}
    </div>
  );
}

const roleOptions = ROLES.map((r) => ({ value: r, label: roleLabel(r) }));

export function MembersTab() {
  const { me } = useSession();
  const { data, error, loading, reload, setData } = useApi("members", (signal) => endpoints.members(signal));
  const [createOpen, setCreateOpen] = useState(false);
  const [rowError, setRowError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const patch = async (m: MemberOut, body: { role?: Role; is_active?: boolean }) => {
    setRowError(null);
    setBusyId(m.membership_id);
    try {
      const updated = await endpoints.updateMember(m.membership_id, body);
      setData((data ?? []).map((x) => (x.membership_id === updated.membership_id ? updated : x)));
    } catch (e) {
      setRowError(`${m.email}: ${errorMessage(e)}`);
    } finally {
      setBusyId(null);
    }
  };

  const columns: Column<MemberOut>[] = [
    {
      key: "name",
      header: "Member",
      render: (m) => (
        <div>
          <p className="font-medium break-words text-slate-900">
            {m.full_name}
            {m.user_id === me.user_id ? <span className="ml-1 text-xs font-normal text-slate-500">(you)</span> : null}
          </p>
          <p className="text-xs break-all text-slate-500">{m.email}</p>
        </div>
      ),
    },
    {
      key: "role",
      header: "Role",
      render: (m) => (
        <Select
          label={`Role for ${m.email}`}
          hideLabel
          value={m.role}
          options={roleOptions}
          disabled={busyId === m.membership_id || m.user_id === me.user_id}
          onChange={(v) => patch(m, { role: v as Role })}
          className="w-44"
        />
      ),
    },
    { key: "status", header: "Status", render: (m) => (m.is_active ? <Badge tone="success">Active</Badge> : <Badge>Deactivated</Badge>) },
    {
      key: "last",
      header: "Last sign-in",
      hideBelow: "md",
      render: (m) => (m.last_login_at ? <span className="tabular" title={formatDateTime(m.last_login_at)}>{formatRelativeDays(m.last_login_at)}</span> : <span className="text-slate-400">Never</span>),
    },
    {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      align: "right",
      render: (m) =>
        m.user_id === me.user_id ? null : (
          <Button size="sm" variant={m.is_active ? "secondary" : "primary"} loading={busyId === m.membership_id} onClick={() => patch(m, { is_active: !m.is_active })}>
            {m.is_active ? "Deactivate" : "Activate"}
          </Button>
        ),
    },
  ];

  if (error) return <ErrorState error={error} onRetry={reload} />;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-slate-600">People who can sign in to this organisation. Deactivating a member ends their sessions.</p>
        <Button variant="primary" onClick={() => setCreateOpen(true)}>
          Add member
        </Button>
      </div>
      {rowError ? <InlineAlert>{rowError}</InlineAlert> : null}
      <DataTable caption="Members" columns={columns} rows={data} rowKey={(m) => m.membership_id} loading={loading} empty={<EmptyState title="No members" className="border-0" />} />
      <CreateMemberModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={(m) => {
          setData([...(data ?? []), m]);
          setCreateOpen(false);
        }}
      />
    </div>
  );
}

function CreateMemberModal({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (m: MemberOut) => void }) {
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [password, setPassword] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const close = () => {
    setEmail("");
    setFullName("");
    setRole("viewer");
    setPassword("");
    setErrors({});
    setServerError(null);
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setServerError(null);
    const errs = validateNewMember({ email, fullName, password });
    setErrors(errs);
    if (Object.keys(errs).length > 0) return;
    setBusy(true);
    try {
      const m = await endpoints.createMember({ email: email.trim(), full_name: fullName.trim(), role, initial_password: password });
      setPassword("");
      onCreated(m);
      close();
    } catch (ex) {
      setServerError(errorMessage(ex));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={close}
      title="Add member"
      description="The member signs in with this email and the initial password you set."
      footer={
        <>
          <Button onClick={close}>Cancel</Button>
          <Button variant="primary" type="submit" form="create-member-form" loading={busy}>
            Add member
          </Button>
        </>
      }
    >
      <form id="create-member-form" onSubmit={submit} className="space-y-3" noValidate>
        {serverError ? <InlineAlert>{serverError}</InlineAlert> : null}
        <TextField label="Email" type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} error={errors.email} required />
        <TextField label="Full name" autoComplete="off" maxLength={200} value={fullName} onChange={(e) => setFullName(e.target.value)} error={errors.fullName} required />
        <Select label="Role" value={role} options={roleOptions} onChange={(v) => setRole(v as Role)} />
        <TextField
          label="Initial password"
          type="password"
          autoComplete="new-password"
          maxLength={256}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={errors.password}
          hint={`At least ${MIN_MEMBER_PASSWORD_LENGTH} characters. Share it with the member through a secure channel.`}
          required
        />
      </form>
    </Modal>
  );
}

const AUDIT_PAGE_SIZE = 25;

export function AuditLogTab() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState("");
  const { data, error, loading, reload } = useApi(`audit:${page}:${action}`, (signal) => endpoints.auditEvents({ page, page_size: AUDIT_PAGE_SIZE, action: action || undefined }, signal));

  const columns: Column<AuditEventOut>[] = [
    { key: "when", header: "When", render: (e) => <span className="tabular whitespace-nowrap">{formatDateTime(e.created_at)}</span> },
    { key: "actor", header: "Actor", render: (e) => <span className="break-all">{e.actor_email ?? "System"}</span> },
    { key: "action", header: "Action", render: (e) => <span className="font-mono text-xs">{e.action}</span> },
    {
      key: "outcome",
      header: "Outcome",
      render: (e) => <Badge tone={e.outcome === "success" ? "success" : e.outcome === "denied" || e.outcome === "failure" ? "danger" : "neutral"}>{humanize(e.outcome)}</Badge>,
    },
    {
      key: "target",
      header: "Target",
      hideBelow: "lg",
      render: (e) => (e.target_type ? <span className="text-xs break-all">{e.target_type}{e.target_id ? ` · ${e.target_id}` : ""}</span> : <span className="text-slate-400">—</span>),
    },
    {
      key: "details",
      header: "Details",
      hideBelow: "md",
      render: (e) =>
        Object.keys(e.details).length === 0 ? (
          <span className="text-slate-400">—</span>
        ) : (
          <ul className="space-y-0.5 text-xs">
            {Object.entries(e.details).map(([k, v]) => (
              <li key={k} className="break-all">
                <span className="text-slate-500">{humanize(k)}:</span> {typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)}
              </li>
            ))}
          </ul>
        ),
    },
    { key: "ip", header: "IP", hideBelow: "xl", render: (e) => <span className="font-mono text-xs">{e.ip_address ?? "—"}</span> },
  ];

  return (
    <div>
      <form
        className="mb-3 flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          const v = new FormData(e.currentTarget).get("action");
          setPage(1);
          setAction(typeof v === "string" ? v.trim() : "");
        }}
      >
        <TextField label="Filter by action" name="action" placeholder="e.g. auth.login" maxLength={64} defaultValue={action} containerClassName="w-64" />
        <Button type="submit">Apply</Button>
      </form>
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <>
          <DataTable caption="Audit events" columns={columns} rows={data?.items} rowKey={(e) => e.id} loading={loading} empty={<EmptyState title="No audit events" className="border-0" />} />
          {data ? <Pagination page={page} pageSize={AUDIT_PAGE_SIZE} total={data.total} onPageChange={setPage} label="events" /> : null}
        </>
      )}
    </div>
  );
}
