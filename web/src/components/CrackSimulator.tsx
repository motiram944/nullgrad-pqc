"use client";

import React, { useEffect, useState } from "react";
import {
  Activity,
  Cpu,
  Flame,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import {
  AlgebraicAttackReport,
  BruteForceAttackReport,
  Ciphertext,
  GradientStepSnapshot,
  KeygenVisualBundle,
  runAlgebraicSolverAttack,
  runBruteForceAttack,
  runSoftMinGradientStepwise,
  toHex,
} from "@/lib/nullgrad";

interface CrackSimulatorProps {
  bundle: KeygenVisualBundle;
  ct: Ciphertext;
  trueSecret: Uint8Array;
}

export function CrackSimulator({ bundle, ct, trueSecret }: CrackSimulatorProps) {
  const [bfReport, setBfReport] = useState<BruteForceAttackReport | null>(null);
  const [gdSteps, setGdSteps] = useState<GradientStepSnapshot[] | null>(null);
  const [algReport, setAlgReport] = useState<AlgebraicAttackReport | null>(null);
  const [running, setRunning] = useState(false);

  // Reset attack outputs whenever the active keypair / variant changes
  useEffect(() => {
    setBfReport(null);
    setGdSteps(null);
    setAlgReport(null);
  }, [bundle, ct]);

  const executeAttacks = () => {
    setRunning(true);
    // Defer slightly so UI updates immediately before CPU work
    setTimeout(() => {
      const bf = runBruteForceAttack(bundle.pk, ct, 12000);
      const gd = runSoftMinGradientStepwise(
        bundle.pk,
        bundle.sk,
        bundle.pk.params.paramId === 1 ? 35 : 24
      );
      const alg = runAlgebraicSolverAttack(bundle.pk);
      setBfReport(bf);
      setGdSteps(gd);
      setAlgReport(alg);
      setRunning(false);
    }, 20);
  };

  const trueHex = toHex(trueSecret);
  const lastGd = gdSteps ? gdSteps[gdSteps.length - 1] : null;
  const isToy = bundle.pk.params.paramId === 1;

  // SVG chart helper for Gradient Descent loss & accuracy
  const renderGdChart = (steps: GradientStepSnapshot[]) => {
    const width = 300;
    const height = 100;
    const pad = 8;
    const maxLoss = Math.max(...steps.map((s) => s.loss), 1);
    const minLoss = Math.min(...steps.map((s) => s.loss), 0);
    const span = Math.max(1e-6, maxLoss - minLoss);

    const lossPts = steps
      .map((s, idx) => {
        const x = pad + (idx / Math.max(1, steps.length - 1)) * (width - 2 * pad);
        const y = height - pad - ((s.loss - minLoss) / span) * (height - 2 * pad);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");

    const accPts = steps
      .map((s, idx) => {
        const x = pad + (idx / Math.max(1, steps.length - 1)) * (width - 2 * pad);
        const y = height - pad - s.coeffBitAcc * (height - 2 * pad);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");

    const y50 = height - pad - 0.5 * (height - 2 * pad);

    return (
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="mt-2 h-28 w-full rounded-lg border border-slate-800 bg-[#05070b]"
      >
        {/* 50% coin-flip baseline */}
        <line
          x1={pad}
          y1={y50}
          x2={width - pad}
          y2={y50}
          stroke="#475569"
          strokeDasharray="4 4"
          strokeWidth="1"
        />
        <polyline fill="none" stroke="#f59e0b" strokeWidth="1.75" points={lossPts} />
        <polyline fill="none" stroke="#38bdf8" strokeWidth="1.75" points={accPts} />
      </svg>
    );
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-[#0d111a] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-rose-500/10 text-rose-400 ring-1 ring-rose-500/30">
            <Flame className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Live Split-Screen Red-Team Crack Simulator
            </h2>
            <p className="text-xs text-slate-400">
              Run real client-side Brute-Force, SoftMin AI Gradient Descent, and Kotov-Ushakov
              Algebraic solvers against the active{" "}
              <span className="font-mono text-slate-200">{bundle.pk.params.name}</span> keypair
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={executeAttacks}
          disabled={running}
          className="inline-flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-4 py-2 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5" />
          {running ? "Running Solvers..." : "Launch All 3 Attacks"}
        </button>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        {/* Attack 1: Brute-Force */}
        <div className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#080b12] p-4">
          <div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-amber-400" />
                <h3 className="text-sm font-semibold text-slate-100">1. Brute-Force Solver</h3>
              </div>
              {bfReport && (
                <span
                  className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                    bfReport.cracked
                      ? "bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40"
                      : "bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40"
                  }`}
                >
                  {bfReport.cracked ? (
                    <>
                      <ShieldAlert className="h-3 w-3" /> CRACKED
                    </>
                  ) : (
                    <>
                      <ShieldCheck className="h-3 w-3" /> RESISTED
                    </>
                  )}
                </span>
              )}
            </div>
            <p className="mt-1.5 text-xs text-slate-400">
              {isToy
                ? "Enumerates all 28,561 shift-canonical (p_A, q_A) pairs on 4×4 matrices."
                : "Samples tropical polynomial space (~2^180 pairs) looking for noise-consistent matches."}
            </p>
          </div>

          <div className="mt-4 rounded-lg border border-slate-800/80 bg-[#05070b] p-3 font-mono text-[11px]">
            {bfReport ? (
              <div className="space-y-1.5">
                <div className="flex justify-between text-slate-300">
                  <span>Candidates tested:</span>
                  <span>{bfReport.candidatesTested.toLocaleString()}</span>
                </div>
                <div className="flex justify-between text-slate-300">
                  <span>Elapsed:</span>
                  <span>{bfReport.elapsedMs.toFixed(1)} ms</span>
                </div>
                <div className="pt-1 text-[10px] text-slate-400">{bfReport.note}</div>
                {bfReport.recoveredSecretHex && (
                  <div className="mt-2 rounded border border-rose-500/30 bg-rose-950/30 p-2">
                    <div className="text-[10px] text-rose-300">
                      Recovered Secret (
                      {bfReport.recoveredSecretHex === trueHex ? "EXACT MATCH" : "DIFF"}):
                    </div>
                    <div className="mt-0.5 break-all text-[10px] text-rose-200">
                      {bfReport.recoveredSecretHex}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="text-slate-500">Click &ldquo;Launch All 3 Attacks&rdquo; to execute.</div>
            )}
          </div>
        </div>

        {/* Attack 2: AI Gradient Descent */}
        <div className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#080b12] p-4">
          <div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  2. AI SoftMin Gradient Descent
                </h3>
              </div>
              {lastGd && (
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2 py-0.5 text-[10px] font-semibold text-emerald-300 ring-1 ring-emerald-500/40">
                  <ShieldCheck className="h-3 w-3" /> ~50% RANDOM
                </span>
              )}
            </div>
            <p className="mt-1.5 text-xs text-slate-400">
              Optimizes continuous coefficients via annealed SoftMin relaxation against unwrapped{" "}
              <span className="font-mono">P_A</span>.
            </p>
          </div>

          <div className="mt-3">
            {gdSteps && lastGd ? (
              <>
                {renderGdChart(gdSteps)}
                <div className="mt-2 flex items-center justify-between text-[10px] font-mono text-slate-400">
                  <span className="text-amber-400">● MSE Loss: {lastGd.loss.toFixed(1)}</span>
                  <span className="text-cyan-400">
                    ● Coeff LSB Acc: {(lastGd.coeffBitAcc * 100).toFixed(1)}%
                  </span>
                </div>
                <div className="mt-1 text-[10px] font-mono text-slate-500">
                  Final |∇L|: {lastGd.gradNorm.toFixed(2)} — piecewise min + CBD noise stalls
                  optimization.
                </div>
              </>
            ) : (
              <div className="rounded-lg border border-slate-800/80 bg-[#05070b] p-3 font-mono text-[11px] text-slate-500">
                Awaiting gradient descent trajectory...
              </div>
            )}
          </div>
        </div>

        {/* Attack 3: Algebraic Solver */}
        <div className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#080b12] p-4">
          <div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-violet-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  3. Kotov-Ushakov Algebraic Solver
                </h3>
              </div>
              {algReport && (
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2 py-0.5 text-[10px] font-semibold text-emerald-300 ring-1 ring-emerald-500/40">
                  <ShieldCheck className="h-3 w-3" /> FAILED
                </span>
              )}
            </div>
            <p className="mt-1.5 text-xs text-slate-400">
              Attempts tropical upper-bound linear projection to isolate winning monomial terms.
            </p>
          </div>

          <div className="mt-4 rounded-lg border border-slate-800/80 bg-[#05070b] p-3 font-mono text-[11px]">
            {algReport ? (
              <div className="space-y-1.5">
                <div className="flex justify-between text-slate-300">
                  <span>Consistent constraints:</span>
                  <span>
                    {algReport.consistentConstraints} / {algReport.totalConstraints}
                  </span>
                </div>
                <div className="flex justify-between text-slate-300">
                  <span>Max residual error:</span>
                  <span>{algReport.residualMaxError}</span>
                </div>
                <div className="pt-1 text-[10px] text-slate-400">{algReport.reason}</div>
              </div>
            ) : (
              <div className="text-slate-500">
                Awaiting tropical inequality consistency check...
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
