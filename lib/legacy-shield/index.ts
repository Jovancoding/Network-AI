/**
 * Legacy Software Shield (opt-in) — lets agents use old command-line
 * programs, databases, and services without writing commands or SQL and
 * without holding credentials.
 *
 * @module LegacyShield
 */

export { checkValues, defineSchema, describeSchema } from './schema';
export type { CheckResult, FieldSpec, FieldValue, ShieldSchema } from './schema';
export { ExtractedRecord, QuarantinedExtractor } from './extractor';
export type { ExtractionModel, ExtractionRequest, ExtractionResult, PlannerView, QuarantinedExtractorOptions } from './extractor';
export { bindSql, buildArgv, checkSlots, defineTemplate, describeTemplate, needsApproval } from './commands';
export type { ArgSpec, BoundSql, CommandTemplate, LegacyTemplate, SlotSpec, SqlTemplate } from './commands';
export { LEGACY_TOOL_PREFIX, LegacyMediator, scrubSecrets } from './mediator';
export type { LegacyApprovalRequest, LegacyEvent, LegacyMediatorOptions, LegacyOutcome, LegacyRequest, SqlDriver } from './mediator';
export { HttpLegacyClient, LegacyShield, RelayLegacyClient } from './flow';
export type { LegacyClient, LegacyPlan, LegacyPlanner, LegacyShieldOptions, LegacyShieldResult } from './flow';
