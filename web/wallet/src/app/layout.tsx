import type { Metadata } from "next";
import { IBM_Plex_Mono, IBM_Plex_Sans } from "next/font/google";
import "./globals.css";
import { signerOrigin } from "../lib/signer-config";

const plexSans = IBM_Plex_Sans({
  variable: "--font-plex-sans",
  weight: ["400", "500", "600", "700"],
  subsets: ["latin"],
});

const plexMono = IBM_Plex_Mono({
  variable: "--font-plex-mono",
  weight: ["400", "500", "600"],
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "Loki — Shielded Multisig",
  description: "A shielded Zcash multisig wallet.",
};

export const dynamic = "force-dynamic";

function runtimeSignerOrigin(): string | undefined {
  try { return signerOrigin(); } catch { return undefined; }
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const origin = runtimeSignerOrigin();
  return (
    <html
      lang="en"
      suppressHydrationWarning
      className={`${plexSans.variable} ${plexMono.variable} h-full antialiased`}
    >
      <head>
        {origin && <meta name="loki-signer-origin" content={origin} />}
        <script
          dangerouslySetInnerHTML={{
            __html:
              "try{var t=localStorage.getItem('loki_theme');if(t==='light'||t==='dark')document.documentElement.setAttribute('data-theme',t)}catch(e){}",
          }}
        />
      </head>
      <body>{children}</body>
    </html>
  );
}
