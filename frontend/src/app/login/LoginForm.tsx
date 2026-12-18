"use client";

import { useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";
import { TextField } from "@/components/ui/Form";
import { InlineAlert } from "@/components/ui/States";
import { safeNextPath } from "@/lib/api";
import { loginErrorMessage, normalizeTenantSlug, validateTenantSlug } from "@/lib/loginErrors";
import { endpoints } from "@/lib/endpoints";

export function LoginForm() {
  const params = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [tenant, setTenant] = useState("");
  const [tenantError, setTenantError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const slugErr = validateTenantSlug(tenant);
    setTenantError(slugErr);
    if (slugErr) return;
    setBusy(true);
    try {
      await endpoints.login({ email: email.trim(), password, tenant_slug: normalizeTenantSlug(tenant) || undefined });
      // Full navigation so the app shell starts with the fresh cookies.
      window.location.assign(safeNextPath(params.get("next")));
    } catch (err) {
      setError(loginErrorMessage(err));
      setBusy(false);
    }
  };

  return (
    <form className="mt-5 space-y-4" onSubmit={onSubmit} noValidate={false}>
      {error ? <InlineAlert>{error}</InlineAlert> : null}
      <TextField label="Email" type="email" name="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
      <TextField label="Password" type="password" name="password" autoComplete="current-password" required maxLength={256} value={password} onChange={(e) => setPassword(e.target.value)} />
      <TextField
        label="Organisation ID (optional)"
        name="tenant"
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        maxLength={64}
        placeholder="e.g. northbridge"
        hint="Leave blank unless your account belongs to more than one organisation."
        error={tenantError}
        value={tenant}
        onChange={(e) => {
          setTenant(e.target.value);
          setTenantError(null);
        }}
      />
      <Button type="submit" variant="primary" className="w-full" loading={busy}>
        Sign in
      </Button>
    </form>
  );
}
