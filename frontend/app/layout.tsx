import type { Metadata } from "next";
import localFont from "next/font/local";
import "./globals.css";
import { AuthProvider } from "@/lib/auth";

// Self-hosted brand fonts (Provenra identity — shared with the marketing site).
const sans = localFont({
  src: "./fonts/ibm-plex-sans-latin.woff2",
  variable: "--font-sans",
  display: "swap",
});
const mono = localFont({
  src: "./fonts/jetbrains-mono-latin.woff2",
  variable: "--font-mono",
  display: "swap",
});
const head = localFont({
  src: "./fonts/bricolage-grotesque-800-latin.woff2",
  variable: "--font-head",
  weight: "800",
  display: "swap",
});

export const metadata: Metadata = {
  title: "Provenra — dashboard",
  description: "Provenra · search-based web vulnerability analysis, powered by the SBVF engine.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable} ${head.variable}`} suppressHydrationWarning>
      <head>
        {/* Apply the saved theme before paint to avoid a flash of the wrong palette. */}
        <script
          dangerouslySetInnerHTML={{
            __html: `(function(){var d=document.documentElement;try{d.setAttribute('data-theme',localStorage.getItem('sbvf-theme')||'dark');}catch(e){d.setAttribute('data-theme','dark');}d.classList.add('js-reveal');})();`,
          }}
        />
      </head>
      <body>
        <AuthProvider>{children}</AuthProvider>
      </body>
    </html>
  );
}
