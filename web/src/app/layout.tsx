import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "NullGrad — Noisy Tropical Matrix Algebra KEM Workbench",
  description:
    "Experimental Anti-AI & Post-Quantum Key Encapsulation Mechanism built on (min, +) tropical matrix polynomials, modular wrap-around, and LWE-style CBD noise.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#07090e] text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
