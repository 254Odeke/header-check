import type { NextConfig } from "next";

// GitHub Pages serves this repository from /header-check.
const config: NextConfig = { output: "export", basePath: "/header-check" };

export default config;
