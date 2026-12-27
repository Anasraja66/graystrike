import type { NextConfig } from "next";

const rawApiTarget = (process.env.API_INTERNAL_URL || "http://127.0.0.1:8001").trim().replace(/\/$/, "");
const apiTarget = /^https?:\/\//i.test(rawApiTarget) ? rawApiTarget : `http://${rawApiTarget}`;

const nextConfig: NextConfig = {
  images: {
    unoptimized: true,
  },
  async rewrites() {
    return [
      {
        source: "/api/v1/:path*",
        destination: `${apiTarget}/api/v1/:path*`,
      },
      {
        source: "/health",
        destination: `${apiTarget}/health`,
      },
    ];
  },
};

export default nextConfig;
