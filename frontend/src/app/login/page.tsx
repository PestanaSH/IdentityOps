import type { Metadata } from "next";
import { Suspense } from "react";
import { LoginForm } from "./LoginForm";

export const metadata: Metadata = { title: "Sign in" };

export default function LoginPage() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-slate-100 px-4 py-12">
      <div className="mb-6 flex items-center gap-2">
        <svg aria-hidden="true" viewBox="0 0 24 24" className="h-8 w-8 text-accent-600" fill="currentColor">
          <path d="M12 2 4 5v6.1c0 5 3.4 9.4 8 10.9 4.6-1.5 8-5.9 8-10.9V5l-8-3Zm0 5a3 3 0 1 1 0 6 3 3 0 0 1 0-6Zm0 13c-2-.7-3.7-2-4.8-3.8.1-1.6 3.2-2.5 4.8-2.5s4.7.9 4.8 2.5C15.7 18 14 19.3 12 20Z" />
        </svg>
        <span className="text-2xl font-semibold tracking-tight text-slate-900">IdentityOps</span>
      </div>
      <main className="w-full max-w-sm rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-lg font-semibold text-slate-900">Sign in</h1>
        <p className="mt-1 text-sm text-slate-600">Active Directory identity risk assessment.</p>
        <Suspense fallback={null}>
          <LoginForm />
        </Suspense>
      </main>
      <p className="mt-6 max-w-sm text-center text-xs text-slate-500">IdentityOps is read-only. It never changes your Active Directory.</p>
    </div>
  );
}
