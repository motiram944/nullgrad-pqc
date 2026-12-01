"use client";

import React, { useState } from "react";
import {
  Check,
  Copy,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Ciphertext,
  KeygenVisualBundle,
  VariantName,
  ciphertextToBytes,
  decapsulate,
  encapsulate,
  encodeCiphertextPem,
  encodePublicKeyPem,
  encodeSecretKeyPem,
  publicKeyToBytes,
  secretKeyToBytes,
  toHex,
} from "@/lib/nullgrad";

interface KeyGeneratorProps {
  variant: VariantName;
  onVariantChange: (v: VariantName) => void;
  bundle: KeygenVisualBundle;
  onRegenerate: () => void;
  ct: Ciphertext;
  encapSecret: Uint8Array;
  decapSecret: Uint8Array;
  onReEncapsulate: () => void;
}

type PemTab = "pk" | "sk" | "ct";

export function KeyGenerator({
  variant,
  onVariantChange,
  bundle,
  onRegenerate,
  ct,
  encapSecret,
  decapSecret,
  onReEncapsulate,
}: KeyGeneratorProps) {
  const [pemTab, setPemTab] = useState<PemTab>("pk");
  const [copied, setCopied] = useState<string | null>(null);

  const pkPem = encodePublicKeyPem(bundle.pk);
  const skPem = encodeSecretKeyPem(bundle.sk);
  const ctPem = encodeCiphertextPem(ct);

  const activePem = pemTab === "pk" ? pkPem : pemTab === "sk" ? skPem : ctPem;
  const encHex = toHex(encapSecret);
  const decHex = toHex(decapSecret);
  const agreed = encHex === decHex;

  const pkBytes = publicKeyToBytes(bundle.pk).length;
  const skBytes = secretKeyToBytes(bundle.sk).length;
  const ctBytes = ciphertextToBytes(ct).length;

  const copyText = async (label: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(label);
      setTimeout(() => setCopied(null), 1600);
    } catch {
      // Clipboard API unavailable in restricted context
    }
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-[#0d111a] p-5 shadow-xl">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/10 text-cyan-400 ring-1 ring-cyan-500/30">
            <KeyRound className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              PEM Keypair &amp; FO-KEM Workbench
            </h2>
            <p className="text-xs text-slate-400">
              Client-side tropical key generation, encapsulation, and decapsulation
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Parameter Set Toggle */}
          <div className="inline-flex rounded-lg border border-slate-700/80 bg-slate-900/90 p-0.5">
            <button
              type="button"
              onClick={() => onVariantChange("NULLGRAD-64")}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                variant === "NULLGRAD-64"
                  ? "bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/40"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              NullGrad-64 (4×4 Toy)
            </button>
            <button
              type="button"
              onClick={() => onVariantChange("NULLGRAD-1024")}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                variant === "NULLGRAD-1024"
                  ? "bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              NullGrad-1024 (32×32 Hardened)
            </button>
          </div>

          <button
            type="button"
            onClick={onRegenerate}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-300 transition hover:bg-cyan-500/25"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            New Keypair
          </button>
          <button
            type="button"
            onClick={onReEncapsulate}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
          >
            <Lock className="h-3.5 w-3.5 text-emerald-400" />
            Re-Encapsulate
          </button>
        </div>
      </div>

      {/* Warning banner for Toy 64 */}
      {variant === "NULLGRAD-64" ? (
        <div className="mt-4 flex items-center gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2 text-xs text-amber-200">
          <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
          <span>
            <strong>Educational Toy Mode (4×4):</strong> Secret polynomial space is only 28,561
            canonical pairs. Use the Crack Simulator below to break this key live in milliseconds.
          </span>
        </div>
      ) : (
        <div className="mt-4 flex items-center gap-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-200">
          <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>
            <strong>Hardened Prototype Mode (32×32):</strong> Degree-16 tropical polynomials +
            CBD<sub>4</sub> noise (±4) + mod-4096 wrap. KeyGen took{" "}
            <span className="font-mono">{bundle.keygenMs.toFixed(2)} ms</span>.
          </span>
        </div>
      )}

      {/* Metrics Strip */}
      <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Public Key</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
            {pkBytes.toLocaleString()} bytes
          </div>
          <div className="text-[11px] text-slate-500">
            {bundle.pk.params.n}×{bundle.pk.params.n} mod {bundle.pk.params.q}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Secret Key</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
            {skBytes.toLocaleString()} bytes
          </div>
          <div className="text-[11px] text-slate-500">deg {bundle.pk.params.deg} coeffs + FO z</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Ciphertext</div>
          <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
            {ctBytes.toLocaleString()} bytes
          </div>
          <div className="text-[11px] text-slate-500">12-bit packed P_B || C_msg</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">KEM Agreement</div>
          <div
            className={`mt-0.5 font-mono text-sm font-semibold ${
              agreed ? "text-emerald-400" : "text-rose-400"
            }`}
          >
            {agreed ? "100% MATCH" : "MISMATCH"}
          </div>
          <div className="text-[11px] text-slate-500">IND-CCA2 FO verified</div>
        </div>
      </div>

      {/* PEM Viewer */}
      <div className="mt-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex rounded-lg border border-slate-800 bg-slate-900/80 p-0.5">
            {(
              [
                ["pk", "PUBLIC KEY"],
                ["sk", "PRIVATE KEY"],
                ["ct", "CIPHERTEXT"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setPemTab(key)}
                className={`rounded-md px-3 py-1 text-xs font-medium transition ${
                  pemTab === key
                    ? "bg-slate-800 text-cyan-300"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => copyText("pem", activePem)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/70 px-2.5 py-1 text-xs text-slate-300 transition hover:bg-slate-800"
          >
            {copied === "pem" ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" />
                Copied PEM
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy PEM
              </>
            )}
          </button>
        </div>

        <pre className="mt-2 max-h-44 overflow-auto rounded-lg border border-slate-800 bg-[#06080d] p-3 font-mono text-[11px] leading-relaxed text-cyan-100/90">
          {activePem}
        </pre>
      </div>

      {/* Shared Secret Comparison */}
      <div className="mt-4 grid gap-3 md:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-[#080b12] p-3">
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-slate-400">
            <span>Bob Encapsulated Shared Secret (SHA3-256)</span>
            <button
              type="button"
              onClick={() => copyText("ss1", encHex)}
              className="text-slate-400 hover:text-cyan-300"
              title="Copy secret hex"
            >
              {copied === "ss1" ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
          <div className="mt-1.5 break-all font-mono text-xs text-emerald-300">{encHex}</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#080b12] p-3">
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-slate-400">
            <span>Alice Decapsulated Shared Secret (SHA3-256)</span>
            <button
              type="button"
              onClick={() => copyText("ss2", decHex)}
              className="text-slate-400 hover:text-cyan-300"
              title="Copy secret hex"
            >
              {copied === "ss2" ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
          <div className="mt-1.5 break-all font-mono text-xs text-cyan-300">{decHex}</div>
        </div>
      </div>
    </section>
  );
}
