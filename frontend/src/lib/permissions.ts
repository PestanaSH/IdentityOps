/** Client-side capability checks. These only hide/disable UI; the backend enforces every rule. */
import type { Role } from "./types";

const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };

export function hasRole(role: Role | null | undefined, minimum: Role): boolean {
  if (!role) return false;
  return RANK[role] >= RANK[minimum];
}

export const can = {
  triageFindings: (role: Role | null | undefined) => hasRole(role, "analyst"),
  addNotes: (role: Role | null | undefined) => hasRole(role, "analyst"),
  runDemoAssessment: (role: Role | null | undefined) => hasRole(role, "admin"),
  importAssessment: (role: Role | null | undefined) => hasRole(role, "admin"),
  manageMembers: (role: Role | null | undefined) => hasRole(role, "admin"),
  viewAuditLog: (role: Role | null | undefined) => hasRole(role, "admin"),
};
