import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// During development the UI runs on :5173 and proxies API calls to the Go
// engine started with `pathsight serve --demo` (default 127.0.0.1:9200).
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": process.env.PATHSIGHT_API ?? "http://127.0.0.1:9200",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
});
