import type { NextConfig } from "next";

const OLD_SITE = [{ type: "host" as const, value: "flux-engine.vercel.app" }];
const SITE = "https://www.flux-engine.app";

const nextConfig: NextConfig = {
  async redirects() {
    return [
      //older links went straight to the sign-in page, before there was a home page
      { source: "/login", has: OLD_SITE, destination: SITE, permanent: true },
      { source: "/:path*", has: OLD_SITE, destination: `${SITE}/:path*`, permanent: true },
    ];
  },
};

export default nextConfig;
