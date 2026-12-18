"use client";

import { ErrorState } from "@/components/ui/States";

export default function AppError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return <ErrorState error={error} onRetry={reset} title="This page failed to render" />;
}
