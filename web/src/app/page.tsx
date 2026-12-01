"use client";

import React, { useMemo, useState } from "react";
import { AlertTriangle, Binary, Shield } from "lucide-react";
import { CrackSimulator } from "@/components/CrackSimulator";
import { KeyGenerator } from "@/components/KeyGenerator";
import { MatrixHeatmap } from "@/components/MatrixHeatmap";
import {
  VariantName,
  decapsulate,
  encapsulate,
  getParams,
  keygenWithVisuals,
} from "@/lib/nullgrad";

const INITIAL_SEED_96 = Uint8Array.from({ length: 96 }, (_, i) => (i * 7 + 13) & 0xff);
const INITIAL_MSG_32 = Uint8Array.from({ length: 32 }, (_, i) => (i * 11 + 42) & 0xff);

export default function HomePage() {
  const [variant, setVariant] = useState<VariantName>("NULLGRAD-1024");
  const [seedOverride, setSeedOverride] = useState<Uint8Array | undefined>(INITIAL_SEED_96);
  const [msgOverride, setMsgOverride] = useState<Uint8Array | undefined>(INITIAL_MSG_32);
  const [regenNonce, setRegenNonce] = useState(0);
  const [encapNonce, setEncapNonce] = useState(0);

  const bundle = useMemo(() => {
    void regenNonce;
    return keygenWithVisuals(variant, seedOverride);
  }, [variant, seedOverride, regenNonce]);

  const { ct, encapSecret, decapSecret } = useMemo(() => {
    void encapNonce;
    const params = getParams(variant);
    const mOv = msgOverride ? msgOverride.subarray(0, params.msgBytes) : undefined;
    const { ct: ciphertext, sharedSecret } = encapsulate(bundle.pk, mOv);
    const dec = decapsulate(bundle.sk, ciphertext);
    return {
      ct: ciphertext,
      encapSecret: sharedSecret,
      decapSecret: dec,
    };
  }, [bundle, variant, msgOverride, encapNonce]);

  const handleVariantChange = (nextVariant: VariantName) => {
    setVariant(nextVariant);
    // Keep current random mode if user already regenerated, or deterministic on fresh load
  };

  const handleRegenerate = () => {
    setSeedOverride(undefined);
    setMsgOverride(undefined);
    setRegenNonce((n) => n + 1);
  };

  const handleReEncapsulate = () => {
    setMsgOverride(undefined);
    setEncapNonce((n) => n + 1);
  };

  return (
    <div className="min-h-screen bg-[#07090e] text-slate-100">
      {/* Top Research Header */}
      <header className="border-b border-slate-800/80 bg-[#090d16]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500/20 to-emerald-500/20 text-cyan-300 ring-1 ring-cyan-500/40">
              <Binary className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-white">NullGrad</h1>
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                  EXPERIMENTAL PQC
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Noisy Tropical Matrix Algebra (min, +) Key Encapsulation &amp; Anti-AI Workbench
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-200">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
            <span>Research prototype only — use ML-KEM / Ed25519 for production</span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6">
        {/* Protocol Summary Strip */}
        <div className="grid gap-3 rounded-xl border border-slate-800/80 bg-[#0b0f18] p-4 text-xs text-slate-300 sm:grid-cols-3">
          <div className="flex items-start gap-2.5">
            <Shield className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
            <div>
              <div className="font-semibold text-slate-100">Tropical Semiring Trapdoor</div>
              <p className="mt-0.5 text-slate-400">
                Two-sided tropical polynomials <span className="font-mono">p(M) ⊗ q(N)</span> over{" "}
                <span className="font-mono">(min, +)</span> commute per base matrix without
                requiring <span className="font-mono">M</span> and <span className="font-mono">N</span>{" "}
                to commute.
              </p>
            </div>
          </div>
          <div className="flex items-start gap-2.5">
            <Shield className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
            <div>
              <div className="font-semibold text-slate-100">Bounded CBD Noise + Mod-Q Wrap</div>
              <p className="mt-0.5 text-slate-400">
                Noise <span className="font-mono">E ∈ [-η, +η]</span> does not amplify under{" "}
                <span className="font-mono">min</span>, enabling exact relative unwrapping and
                100% FO agreement.
              </p>
            </div>
          </div>
          <div className="flex items-start gap-2.5">
            <Shield className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <div>
              <div className="font-semibold text-slate-100">Null-Gradient AI Defense</div>
              <p className="mt-0.5 text-slate-400">
                Piecewise-flat <span className="font-mono">min</span> argmin switching + mod-4096
                discontinuities + LWE noise trap neural attackers at ~50% random chance.
              </p>
            </div>
          </div>
        </div>

        <KeyGenerator
          variant={variant}
          onVariantChange={handleVariantChange}
          bundle={bundle}
          onRegenerate={handleRegenerate}
          ct={ct}
          encapSecret={encapSecret}
          decapSecret={decapSecret}
          onReEncapsulate={handleReEncapsulate}
        />

        <MatrixHeatmap bundle={bundle} />

        <CrackSimulator bundle={bundle} ct={ct} trueSecret={encapSecret} />
      </main>
    </div>
  );
}
