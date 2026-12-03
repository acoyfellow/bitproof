export type EvidenceKind = "observed" | "projected" | "realized";
export type ClaimVerdict = "proven" | "verified-disproved" | "unproven";

export interface Receipt {
  id: string;
  experiment: string;
  timestamp: string;
  verdict: ClaimVerdict;
  intent: string;
  execution: {
    device: string;
    command: string;
  };
  observed: Record<string, unknown>;
  projected: string[];
  realized: string[];
  constraintCleared: string;
  cost: {
    bytes?: number;
    latencyUs?: number;
    proofMs?: number;
    freeHeapBytes?: number;
  };
  sha256: string;
}

export function validateReceipt(r: Receipt): string[] {
  const errors: string[] = [];
  if (!r.id) errors.push("missing id");
  if (!r.experiment) errors.push("missing experiment");
  if (!r.intent) errors.push("missing intent");
  if (!r.observed || Object.keys(r.observed).length === 0) {
    errors.push("observed evidence must be non-empty");
  }
  if (!r.sha256 || r.sha256.length < 8) errors.push("missing sha256");
  return errors;
}
