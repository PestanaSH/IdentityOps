"use client";

import { Suspense } from "react";
import { Tabs } from "@/components/ui/Tabs";
import { PageHeader } from "@/components/ui/PageHeader";
import { can } from "@/lib/permissions";
import { getString } from "@/lib/query";
import { useSession } from "@/lib/session";
import { useQueryState } from "@/lib/useQueryState";
import { AuditLogTab, MembersTab, ProfileTab, RulesTab } from "./tabs";

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" description="Your profile, the detection rules in use, and organisation administration." />
      <Suspense fallback={null}>
        <SettingsView />
      </Suspense>
    </>
  );
}

function SettingsView() {
  const { me } = useSession();
  const { params, update } = useQueryState();
  const tabs = [
    { id: "profile", label: "Profile" },
    { id: "rules", label: "Detection rules" },
    ...(can.manageMembers(me.role) ? [{ id: "members", label: "Members" }] : []),
    ...(can.viewAuditLog(me.role) ? [{ id: "audit", label: "Audit log" }] : []),
  ];
  const requested = getString(params, "tab");
  const active = tabs.some((t) => t.id === requested) ? requested : "profile";

  return (
    <Tabs label="Settings sections" tabs={tabs} active={active} onChange={(id) => update({ tab: id === "profile" ? null : id })}>
      {active === "profile" ? <ProfileTab /> : null}
      {active === "rules" ? <RulesTab /> : null}
      {active === "members" ? <MembersTab /> : null}
      {active === "audit" ? <AuditLogTab /> : null}
    </Tabs>
  );
}
