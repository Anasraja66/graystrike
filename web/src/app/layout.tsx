import type { Metadata } from "next";
import { headers } from "next/headers";
import { IBM_Plex_Mono, Manrope } from "next/font/google";
import "./globals.css";
import SupportChatbotWidget from "@/components/SupportChatbotWidget";

const manrope = Manrope({
  subsets: ["latin"],
  variable: "--font-sans",
  weight: ["400", "500", "600", "700", "800"],
});

const ibmMono = IBM_Plex_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  weight: ["500", "600"],
});

export const metadata: Metadata = {
  title: "GrayStrike — Simple Website Security for Business Owners",
  description:
    "Check your website security score in 30 seconds, block threats in 1 click, and download Cyber Essentials evidence packs without technical complexity.",
  verification: {
    google: "c4EAEqwmmTFsmw7qzNxKnJDu-KkHzYcTn3nY8SQPX_8",
  },
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // Reading x-nonce activates Next.js per-request cryptographic nonce stamping on hydration scripts
  const reqHeaders = await headers();
  const nonce = reqHeaders.get("x-nonce") || undefined;
  return (
    <html lang="en" className={`${manrope.variable} ${ibmMono.variable}`} data-csp-nonce={nonce ? "active" : undefined}>
      <body>
        {children}
        <SupportChatbotWidget />
      </body>
    </html>
  );
}
