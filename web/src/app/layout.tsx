import type { Metadata } from "next";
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
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${manrope.variable} ${ibmMono.variable}`}>
      <body>
        {children}
        <SupportChatbotWidget />
      </body>
    </html>
  );
}
