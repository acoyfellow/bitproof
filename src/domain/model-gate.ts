// Domain model: ModelGate (commands, events, rejections in one file)
// Designed to host via Domain.InMemory now and DomainCloudflare.layerDurableObjects() later.

export const MAX_MODEL_BYTES = 8272;

export type Rejection =
  | { _tag: "ProofMissing" }
  | { _tag: "ProofNotUnsat"; invariant: string }
  | { _tag: "SizeBudgetExceeded"; bytes: number; maxBytes: number }
  | { _tag: "RegressionDetected"; falseDenials: number }
  | { _tag: "BaseWeightsMutated" }
  | { _tag: "SchemaHashMismatch"; expected: string; actual: string };

export interface ProofAttachment {
  invariant: string;
  unsat: boolean;
  proofMs: number;
  solver: "z3" | "cadical" | "wasm-sat";
}

export interface ModelCandidate {
  id: string;
  baseSha256: string;
  bytes: number;
  falseDenials: number;
  proofs: ProofAttachment[];
}

export interface GateState {
  activeGeneration: number;
  activeModelId: string | null;
  frozenBaseSha256: string;
  history: Array<{ generation: number; modelId: string; bytes: number }>;
}

export type GateEvent = {
  _tag: "ModelPromoted";
  generation: number;
  modelId: string;
  bytes: number;
};

export type GateResult =
  | { ok: true; state: GateState; event: GateEvent }
  | { ok: false; rejection: Rejection };

export function initialGateState(frozenBaseSha256: string): GateState {
  return {
    activeGeneration: 0,
    activeModelId: null,
    frozenBaseSha256,
    history: [],
  };
}

export function promoteModel(state: GateState, candidate: ModelCandidate): GateResult {
  if (candidate.baseSha256 !== state.frozenBaseSha256) {
    return { ok: false, rejection: { _tag: "BaseWeightsMutated" } };
  }
  if (candidate.bytes > MAX_MODEL_BYTES) {
    return {
      ok: false,
      rejection: { _tag: "SizeBudgetExceeded", bytes: candidate.bytes, maxBytes: MAX_MODEL_BYTES },
    };
  }
  if (candidate.falseDenials > 0) {
    return { ok: false, rejection: { _tag: "RegressionDetected", falseDenials: candidate.falseDenials } };
  }
  if (candidate.proofs.length === 0) {
    return { ok: false, rejection: { _tag: "ProofMissing" } };
  }
  for (const p of candidate.proofs) {
    if (!p.unsat) {
      return { ok: false, rejection: { _tag: "ProofNotUnsat", invariant: p.invariant } };
    }
  }
  const generation = state.activeGeneration + 1;
  const event: GateEvent = {
    _tag: "ModelPromoted",
    generation,
    modelId: candidate.id,
    bytes: candidate.bytes,
  };
  return {
    ok: true,
    event,
    state: {
      ...state,
      activeGeneration: generation,
      activeModelId: candidate.id,
      history: [...state.history, { generation, modelId: candidate.id, bytes: candidate.bytes }],
    },
  };
}
