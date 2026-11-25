// Type-level tests for the catalog Rule union: each @ts-expect-error line must keep erroring,
// so a change that weakens the union fails `tsc --noEmit` in npm run build.
import type { Origin, Rule, Status } from "@/lib/catalog";

// The discriminating fields only, per union member: Pick alone does not distribute, so the
// conditional type maps over Rule and keeps { role: MadeRole; status: RunStatus; origin?: never;
// reportType?: never } | { role: "reviewed"; status: ReviewStatus; origin: Origin; reportType: ReportType }.
type Shape = Rule extends infer R ? (R extends Rule ? Pick<R, "role" | "status" | "origin" | "reportType"> : never) : never;

// v1 — valid: an upstream rule reviewed to a PARTIAL fix of a false-positive complaint.
export const v1ReviewedPartial: Shape = { role: "reviewed", status: "PARTIAL", origin: "upstream", reportType: "false_positive" };

// v2 — valid: a generated rule cannot hold an origin, and none is required.
export const v2GeneratedComplete: Shape = { role: "generated", status: "COMPLETE" };

// i1 — a reviewed rule must say where the rule it reviews comes from.
// @ts-expect-error a reviewed rule without an origin is rejected
export const i1ReviewedNoOrigin: Shape = { role: "reviewed", status: "PARTIAL" };

// i2 — WONT_FIX is a review-only outcome.
// @ts-expect-error a generated rule cannot end WONT_FIX
export const i2GeneratedWontFix: Shape = { role: "generated", status: "WONT_FIX" };

// i3 — every Status needs a STATUS_NOTE entry: a new status without a note is rejected.
// @ts-expect-error Record<Status, string> without WONT_FIX is missing a key
export const i3StatusWithoutNote: Record<Status, string> = { COMPLETE: "c", PARTIAL: "p", BLOCKED: "b", UNKNOWN: "u" };

// i4 — origin is a review-only field.
// @ts-expect-error a non-reviewed rule cannot carry an origin
export const i4OriginOnGenerated: Shape = { role: "generated", status: "COMPLETE", origin: "fork" };

// i5 — a reviewed rule must also say which complaint it answers.
// @ts-expect-error a reviewed rule without a report type is rejected
export const i5ReviewedNoReportType: Shape = { role: "reviewed", status: "PARTIAL", origin: "upstream" };

// i6 — reportType is a review-only field.
// @ts-expect-error a non-reviewed rule cannot carry a report type
export const i6ReportTypeOnGenerated: Shape = { role: "generated", status: "COMPLETE", reportType: "false_positive" };

// Keep Origin referenced (the union member Shape uses is the point of these tests).
export const allOrigins: Origin[] = ["upstream", "fork", "generated"];
