/** Resolve the backend origin used by the same-origin `/api/*` proxy. Server-side only. */
export function backendOrigin(env: string | undefined): string {
  return (env && env.trim() !== "" ? env.trim() : "http://localhost:8000").replace(/\/+$/, "");
}
