"use client";

import React, { useMemo, useState } from "react";
import { Grid3X3 } from "lucide-react";
import { KeygenVisualBundle } from "@/lib/nullgrad";

interface MatrixHeatmapProps {
  bundle: KeygenVisualBundle;
}

function lerpColor(
  c1: [number, number, number],
  c2: [number, number, number],
  t: number
): string {
  const clamped = Math.max(0, Math.min(1, t));
  const r = Math.round(c1[0] + (c2[0] - c1[0]) * clamped);
  const g = Math.round(c1[1] + (c2[1] - c1[1]) * clamped);
  const b = Math.round(c1[2] + (c2[2] - c1[2]) * clamped);
  return `rgb(${r}, ${g}, ${b})`;
}

function colorBaseM(val: number, maxBound: number): string {
  const t = val / Math.max(1, maxBound - 1);
  if (t < 0.5) return lerpColor([13, 21, 45], [14, 116, 144], t * 2);
  return lerpColor([14, 116, 144], [103, 232, 249], (t - 0.5) * 2);
}

function colorNoiseE(val: number, eta: number): string {
  if (val < 0) return lerpColor([30, 41, 59], [56, 189, 248], Math.abs(val) / eta);
  if (val > 0) return lerpColor([30, 41, 59], [244, 63, 94], val / eta);
  return "rgb(30, 41, 59)";
}

function colorPublicP(val: number, q: number): string {
  const t = val / Math.max(1, q - 1);
  if (t < 0.33) return lerpColor([15, 23, 42], [16, 185, 129], t / 0.33);
  if (t < 0.66) return lerpColor([16, 185, 129], [56, 189, 248], (t - 0.33) / 0.33);
  return lerpColor([56, 189, 248], [250, 204, 21], (t - 0.66) / 0.34);
}

interface SingleGridProps {
  title: string;
  subtitle: string;
  n: number;
  values: Int32Array;
  getColor: (val: number) => string;
  hoveredIdx: number | null;
  onHover: (idx: number | null) => void;
  legendLeft: string;
  legendRight: string;
  legendGradient: string;
}

function SingleHeatmapGrid({
  title,
  subtitle,
  n,
  values,
  getColor,
  hoveredIdx,
  onHover,
  legendLeft,
  legendRight,
  legendGradient,
}: SingleGridProps) {
  const cells = useMemo(() => {
    const arr: { idx: number; val: number; bg: string }[] = [];
    for (let i = 0; i < values.length; i++) {
      arr.push({ idx: i, val: values[i], bg: getColor(values[i]) });
    }
    return arr;
  }, [values, getColor]);

  return (
    <div className="flex flex-col rounded-xl border border-slate-800 bg-[#080b12] p-3.5">
      <div className="mb-2.5 flex items-baseline justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
          <p className="text-[11px] text-slate-400">{subtitle}</p>
        </div>
        <span className="font-mono text-[11px] text-slate-500">
          {n}×{n}
        </span>
      </div>

      <div
        className="mx-auto grid aspect-square w-full max-w-[270px] overflow-hidden rounded-lg border border-slate-800 bg-slate-950"
        style={{
          gridTemplateColumns: `repeat(${n}, minmax(0, 1fr))`,
          gap: n === 4 ? "3px" : "1px",
          padding: n === 4 ? "4px" : "2px",
        }}
        onMouseLeave={() => onHover(null)}
      >
        {cells.map((cell) => {
          const isHovered = hoveredIdx === cell.idx;
          return (
            <div
              key={cell.idx}
              onMouseEnter={() => onHover(cell.idx)}
              style={{ backgroundColor: cell.bg }}
              className={`relative flex items-center justify-center transition-transform ${
                isHovered ? "z-10 scale-125 ring-2 ring-white" : ""
              }`}
            >
              {n === 4 && (
                <span className="font-mono text-[11px] font-semibold text-white drop-shadow-[0_1px_2px_rgba(0,0,0,0.9)]">
                  {cell.val}
                </span>
              )}
            </div>
          );
        })}
      </div>

      <div className="mt-3 flex items-center gap-2 text-[10px] font-mono text-slate-400">
        <span>{legendLeft}</span>
        <div
          className="h-2 flex-1 rounded-full border border-slate-800"
          style={{ background: legendGradient }}
        />
        <span>{legendRight}</span>
      </div>
    </div>
  );
}

export function MatrixHeatmap({ bundle }: MatrixHeatmapProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const { params } = bundle.pk;
  const n = params.n;

  const inspectInfo = useMemo(() => {
    if (hoveredIdx === null || hoveredIdx >= n * n) return null;
    const row = Math.floor(hoveredIdx / n);
    const col = hoveredIdx % n;
    return {
      row,
      col,
      mVal: bundle.baseM[hoveredIdx],
      eVal: bundle.noiseE[hoveredIdx],
      xVal: bundle.cleanX[hoveredIdx],
      pVal: bundle.publicP[hoveredIdx],
    };
  }, [hoveredIdx, n, bundle]);

  return (
    <section className="rounded-xl border border-slate-800 bg-[#0d111a] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/10 text-emerald-400 ring-1 ring-emerald-500/30">
            <Grid3X3 className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Noisy Tropical Matrix Pipeline Heatmap
            </h2>
            <p className="text-xs text-slate-400">
              Hover any cell to inspect coordinates across{" "}
              <span className="font-mono text-slate-300">
                P = (p_A(M) ⊗ q_A(N) + E) mod {params.q}
              </span>
            </p>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#07090e] px-3 py-1.5 font-mono text-xs text-slate-300">
          {inspectInfo ? (
            <span>
              [{inspectInfo.row}, {inspectInfo.col}] M=
              <span className="text-cyan-300">{inspectInfo.mVal}</span> | Clean X=
              <span className="text-slate-200">{inspectInfo.xVal}</span> | E=
              <span className={inspectInfo.eVal >= 0 ? "text-rose-300" : "text-sky-300"}>
                {inspectInfo.eVal >= 0 ? `+${inspectInfo.eVal}` : inspectInfo.eVal}
              </span>{" "}
              | P=<span className="text-emerald-300">{inspectInfo.pVal}</span>
            </span>
          ) : (
            <span className="text-slate-500">Hover any matrix cell to inspect entry math</span>
          )}
        </div>
      </div>

      <div className="mt-4 grid gap-4 md:grid-cols-3">
        <SingleHeatmapGrid
          title="1. Base Matrix M"
          subtitle={`SHAKE-256 derived in [0, ${params.baseBound - 1}]`}
          n={n}
          values={bundle.baseM}
          getColor={(v) => colorBaseM(v, params.baseBound)}
          hoveredIdx={hoveredIdx}
          onHover={setHoveredIdx}
          legendLeft="0"
          legendRight={`${params.baseBound - 1}`}
          legendGradient="linear-gradient(to right, rgb(13,21,45), rgb(14,116,144), rgb(103,232,249))"
        />

        <SingleHeatmapGrid
          title="2. Bounded LWE Noise E"
          subtitle={`CBD(η=${params.noiseBound}) in [-${params.noiseBound}, +${params.noiseBound}]`}
          n={n}
          values={bundle.noiseE}
          getColor={(v) => colorNoiseE(v, params.noiseBound)}
          hoveredIdx={hoveredIdx}
          onHover={setHoveredIdx}
          legendLeft={`-${params.noiseBound}`}
          legendRight={`+${params.noiseBound}`}
          legendGradient="linear-gradient(to right, rgb(56,189,248), rgb(30,41,59), rgb(244,63,94))"
        />

        <SingleHeatmapGrid
          title="3. Public Matrix P"
          subtitle={`Wrapped tropical product mod ${params.q}`}
          n={n}
          values={bundle.publicP}
          getColor={(v) => colorPublicP(v, params.q)}
          hoveredIdx={hoveredIdx}
          onHover={setHoveredIdx}
          legendLeft="0"
          legendRight={`${params.q - 1}`}
          legendGradient="linear-gradient(to right, rgb(15,23,42), rgb(16,185,129), rgb(56,189,248), rgb(250,204,21))"
        />
      </div>
    </section>
  );
}
